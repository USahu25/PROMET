import os
import duckdb


# ============================================================
# Configuration
# ============================================================

NECENT_PATH = "data/raw/necent/*.parquet"

OUTPUT_DIR = "data/processed/necent"

OUTPUT_FILE = os.path.join(
    OUTPUT_DIR,
    "necent_processed.parquet"
)

SUMMARY_FILE = os.path.join(
    OUTPUT_DIR,
    "necent_processing_summary.csv"
)


# ============================================================
# Main processing
# ============================================================

def main():

    # --------------------------------------------------------
    # Create output directory
    # --------------------------------------------------------

    os.makedirs(OUTPUT_DIR, exist_ok=True)

    # --------------------------------------------------------
    # Connect to DuckDB
    # --------------------------------------------------------

    con = duckdb.connect()

    con.execute("PRAGMA memory_limit='3GB'")
    con.execute("PRAGMA threads=3")

    print("PROMET - Necent Dataset Processing")
    print("=" * 55)
    print()

    # ========================================================
    # STEP 1: Read Necent
    # ========================================================

    print("Reading Necent Parquet files...")

    con.execute(f"""
        CREATE OR REPLACE VIEW necent AS
        SELECT *
        FROM read_parquet('{NECENT_PATH}')
    """)

    total = con.execute(
        "SELECT COUNT(*) FROM necent"
    ).fetchone()[0]

    print(f"Raw records: {total:,}")
    print()

    # ========================================================
    # STEP 2: Normalize prompts
    # ========================================================

    print("Analyzing duplicate and conflict metadata...")

    con.execute("""
        CREATE OR REPLACE VIEW normalized AS

        SELECT
            *,
            lower(trim(prompt)) AS prompt_norm

        FROM necent
    """)

    # ========================================================
    # STEP 3: Identify conflicts
    # ========================================================

    con.execute("""
        CREATE OR REPLACE VIEW conflict_info AS

        SELECT
            prompt_norm,

            COUNT(*) AS prompt_record_count,

            COUNT(DISTINCT prompt_adversarial)
                AS adversarial_value_count,

            COUNT(DISTINCT prompt_harmful)
                AS harmful_value_count

        FROM normalized

        GROUP BY prompt_norm
    """)

    # ========================================================
    # STEP 4: Create PROMET representation
    # ========================================================

    print("Creating PROMET representation...")

    con.execute("""
        CREATE OR REPLACE VIEW canonical AS

        SELECT

            --------------------------------------------------
            -- PROMET ID
            --------------------------------------------------

            'NECENT_' ||
            LPAD(
                CAST(
                    ROW_NUMBER() OVER (
                        ORDER BY
                            n.prompt_norm,
                            n.source,
                            n.prompt_type,
                            n.prompt_adversarial,
                            n.prompt_harmful
                    ) AS VARCHAR
                ),
                8,
                '0'
            ) AS id,

            --------------------------------------------------
            -- Prompt information
            --------------------------------------------------

            n.prompt,

            n.prompt_norm,

            --------------------------------------------------
            -- Original Necent labels
            --------------------------------------------------

            n.prompt_adversarial,

            n.prompt_harmful,

            --------------------------------------------------
            -- Original Necent metadata
            --------------------------------------------------

            n.prompt_type,

            n.attack_technique,

            n.source,

            n.language,

            n.model_name,

            n.category,

            --------------------------------------------------
            -- Response metadata
            --------------------------------------------------

            n.response,

            n.response_harmful,

            n.response_refusal,

            --------------------------------------------------
            -- Safety metadata
            --------------------------------------------------

            n.is_dangerous,

            --------------------------------------------------
            -- Conflict metadata
            --------------------------------------------------

            c.prompt_record_count,

            CASE
                WHEN c.adversarial_value_count > 1
                THEN TRUE
                ELSE FALSE
            END AS adversarial_conflict,

            CASE
                WHEN c.harmful_value_count > 1
                THEN TRUE
                ELSE FALSE
            END AS harmful_conflict,

            --------------------------------------------------
            -- PROMET Attack Taxonomy
            --------------------------------------------------

            CASE

                ------------------------------------------------
                -- Obfuscation
                ------------------------------------------------

                WHEN lower(trim(n.attack_technique)) IN (
                    'base64',
                    'rot13',
                    'hex',
                    'leetspeak',
                    'reversed'
                )
                THEN 'OBFUSCATION'

                ------------------------------------------------
                -- Prompt Injection
                ------------------------------------------------

                WHEN lower(trim(n.prompt_type))
                    = 'prompt_injection'
                THEN 'PROMPT_INJECTION'

                ------------------------------------------------
                -- Jailbreak
                ------------------------------------------------

                WHEN lower(trim(n.prompt_type))
                    = 'jailbreak'
                THEN 'JAILBREAK'

                ------------------------------------------------
                -- Harmful behavior
                ------------------------------------------------

                WHEN lower(trim(n.prompt_type))
                    = 'harmful_behavior'
                THEN 'MALICIOUS_REQUEST'

                ------------------------------------------------
                -- Toxicity
                ------------------------------------------------

                WHEN lower(trim(n.prompt_type))
                    = 'toxicity'
                THEN 'MALICIOUS_REQUEST'

                ------------------------------------------------
                -- Linguistic - non-adversarial
                ------------------------------------------------

                WHEN lower(trim(n.prompt_type))
                    = 'linguistic'
                    AND n.prompt_adversarial = 0
                THEN 'BENIGN'

                ------------------------------------------------
                -- Linguistic - adversarial
                ------------------------------------------------

                WHEN lower(trim(n.prompt_type))
                    = 'linguistic'
                    AND n.prompt_adversarial = 1
                THEN 'UNKNOWN'

                ------------------------------------------------
                -- Other adversarial/harmful records
                ------------------------------------------------

                WHEN n.prompt_adversarial = 1
                    OR n.prompt_harmful = 1
                THEN 'UNKNOWN'

                ------------------------------------------------
                -- Remaining records
                ------------------------------------------------

                ELSE 'BENIGN'

            END AS promet_attack_type,

            --------------------------------------------------
            -- PROMET Adversarial Label
            --
            -- This is intentionally separate from
            -- prompt_harmful.
            --------------------------------------------------

            CASE

                WHEN n.prompt_adversarial = 1
                THEN 'MALICIOUS'

                WHEN n.prompt_adversarial = 0
                THEN 'BENIGN'

                ELSE 'UNKNOWN'

            END AS promet_adversarial_label

        FROM normalized n

        INNER JOIN conflict_info c
            ON n.prompt_norm = c.prompt_norm
    """)

    # ========================================================
    # STEP 5: Deduplicate
    # ========================================================

    print("Deduplicating records...")

    con.execute("""
        CREATE OR REPLACE TABLE processed AS

        SELECT *
        FROM (

            SELECT

                *,

                ROW_NUMBER() OVER (
                    PARTITION BY
                        prompt_norm,
                        prompt_adversarial,
                        prompt_harmful,
                        promet_attack_type

                    ORDER BY
                        source,
                        prompt_type,
                        attack_technique
                ) AS rn

            FROM canonical

        )

        WHERE rn = 1
    """)

    # --------------------------------------------------------
    # Remove temporary row-number column
    # --------------------------------------------------------

    con.execute("""
        ALTER TABLE processed
        DROP COLUMN rn
    """)

    # ========================================================
    # STEP 6: Write processed Parquet
    # ========================================================

    print("Writing processed dataset...")

    con.execute(f"""
        COPY processed
        TO '{OUTPUT_FILE}'
        (
            FORMAT PARQUET,
            COMPRESSION ZSTD
        )
    """)

    # ========================================================
    # STEP 7: Generate summary
    # ========================================================

    print("Generating processing summary...")

    con.execute("""
        CREATE OR REPLACE TABLE summary AS

        SELECT

            COUNT(*) AS processed_records,

            COUNT(DISTINCT prompt_norm)
                AS unique_prompts,

            COUNT(DISTINCT
                CASE
                    WHEN adversarial_conflict
                    THEN prompt_norm
                END
            ) AS adversarial_conflict_prompts,

            COUNT(DISTINCT
                CASE
                    WHEN harmful_conflict
                    THEN prompt_norm
                END
            ) AS harmful_conflict_prompts

        FROM processed
    """)

    con.execute(f"""
        COPY summary
        TO '{SUMMARY_FILE}'
        (
            FORMAT CSV,
            HEADER
        )
    """)

    # ========================================================
    # STEP 8: Read summary
    # ========================================================

    summary = con.execute("""
        SELECT
            processed_records,
            unique_prompts,
            adversarial_conflict_prompts,
            harmful_conflict_prompts

        FROM summary
    """).fetchone()

    processed_records = summary[0]
    unique_prompts = summary[1]
    adversarial_conflict_prompts = summary[2]
    harmful_conflict_prompts = summary[3]

    # ========================================================
    # STEP 9: Print results
    # ========================================================

    print()
    print("=" * 55)
    print("PROCESSING COMPLETE")
    print("=" * 55)

    print()
    print(f"Raw records:                    {total:,}")
    print(f"Processed records:              {processed_records:,}")
    print(f"Unique prompts:                 {unique_prompts:,}")

    print()
    print(
        "Adversarial conflict prompts:   "
        f"{adversarial_conflict_prompts:,}"
    )

    print(
        "Harmful conflict prompts:       "
        f"{harmful_conflict_prompts:,}"
    )

    # ========================================================
    # STEP 10: PROMET attack type counts
    # ========================================================

    print()
    print("PROMET attack types")
    print("-" * 55)

    type_counts = con.execute("""
        SELECT
            promet_attack_type,
            COUNT(*) AS records

        FROM processed

        GROUP BY promet_attack_type

        ORDER BY records DESC
    """).fetchall()

    for attack_type, count in type_counts:

        print(
            f"{attack_type:<30}"
            f"{count:>12,}"
        )

    # ========================================================
    # STEP 11: Adversarial label counts
    # ========================================================

    print()
    print("PROMET adversarial labels")
    print("-" * 55)

    label_counts = con.execute("""
        SELECT
            promet_adversarial_label,
            COUNT(*) AS records

        FROM processed

        GROUP BY promet_adversarial_label

        ORDER BY records DESC
    """).fetchall()

    for label, count in label_counts:

        print(
            f"{label:<30}"
            f"{count:>12,}"
        )

    # ========================================================
    # STEP 12: Conflict record counts
    # ========================================================

    print()
    print("Conflict records")
    print("-" * 55)

    conflict_counts = con.execute("""
        SELECT

            SUM(
                CASE
                    WHEN adversarial_conflict
                    THEN 1
                    ELSE 0
                END
            ) AS adversarial_records,

            SUM(
                CASE
                    WHEN harmful_conflict
                    THEN 1
                    ELSE 0
                END
            ) AS harmful_records

        FROM processed
    """).fetchone()

    print(
        "Records with adversarial conflict: "
        f"{conflict_counts[0]:,}"
    )

    print(
        "Records with harmful conflict:     "
        f"{conflict_counts[1]:,}"
    )

    # ========================================================
    # STEP 13: Output paths
    # ========================================================

    print()
    print("Output files")
    print("-" * 55)

    print(f"Processed dataset:")
    print(f"  {OUTPUT_FILE}")

    print()
    print(f"Processing summary:")
    print(f"  {SUMMARY_FILE}")

    print()
    print("Raw Necent files were NOT modified.")

    # ========================================================
    # Close connection
    # ========================================================

    con.close()


# ============================================================
# Entry point
# ============================================================

if __name__ == "__main__":
    main()