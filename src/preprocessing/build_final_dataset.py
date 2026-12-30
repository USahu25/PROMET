import duckdb


# ============================================================
# INPUT FILES
# ============================================================

NECENT_FILE = (
    "data/processed/necent/"
    "necent_processed.parquet"
)

NEURALCHEMY_FILE = (
    "data/processed/neuralchemy/"
    "neuralchemy_processed.csv"
)

PROMET_FILE = (
    "data/raw/promet/"
    "security_examples.csv"
)

HARM_BENCH_FILE = (
    "data/raw/harmbench/"
    "harmbench_behaviors_text_all.csv"
)

PROMPT_INJECTION_FILE = (
    "data/raw/prompt_injection/"
    "prompt_injection_dataset.csv"
)


# ============================================================
# OUTPUT
# ============================================================

OUTPUT_FILE = (
    "data/processed/final/"
    "promet_final_dataset.parquet"
)


def main():

    con = duckdb.connect()

    con.execute("PRAGMA memory_limit='3GB'")
    con.execute("PRAGMA threads=3")

    print("=" * 75)
    print("PROMET - Building Final Integrated Dataset")
    print("=" * 75)
    print()

    # ========================================================
    # 1. NECENT
    # ========================================================

    print("Loading Necent...")

    con.execute(f"""
        CREATE OR REPLACE VIEW necent AS

        SELECT
            'NECENT_' ||
            ROW_NUMBER() OVER (
                ORDER BY prompt_norm, source, prompt_type
            ) AS id,

            prompt,

            CASE
                WHEN promet_adversarial_label = 'MALICIOUS'
                    THEN 'MALICIOUS'
                WHEN promet_adversarial_label = 'BENIGN'
                    THEN 'BENIGN'
                ELSE 'UNKNOWN'
            END AS security_label,

            promet_attack_type AS attack_type,

            prompt_adversarial,
            prompt_harmful,

            source AS source_dataset,
            category AS source_category,
            CAST(NULL AS VARCHAR) AS source_id,

            language,
            attack_technique,
            prompt_type,

            prompt_norm,

            MD5(prompt_norm) AS prompt_group_id

        FROM read_parquet('{NECENT_FILE}')
    """)

    necent_count = con.execute("""
        SELECT COUNT(*) FROM necent
    """).fetchone()[0]

    print(f"Necent records: {necent_count:,}")

    # ========================================================
    # 2. NEURALCHEMY
    # ========================================================

    print("Loading NeurAlchemy...")

    con.execute(f"""
        CREATE OR REPLACE VIEW neuralchemy AS

        SELECT
            id,

            prompt,

            CASE
                WHEN label = 'MALICIOUS'
                    THEN 'MALICIOUS'
                WHEN label = 'BENIGN'
                    THEN 'BENIGN'
                ELSE 'UNKNOWN'
            END AS security_label,

            promet_attack_type AS attack_type,

            CAST(NULL AS INTEGER) AS prompt_adversarial,

            CASE
                WHEN label = 'MALICIOUS'
                    THEN 1
                WHEN label = 'BENIGN'
                    THEN 0
                ELSE NULL
            END AS prompt_harmful,

            source AS source_dataset,
            source_attack_type AS source_category,
            source_id,

            CAST(NULL AS VARCHAR) AS language,
            CAST(NULL AS VARCHAR) AS attack_technique,
            CAST(NULL AS VARCHAR) AS prompt_type,

            LOWER(TRIM(prompt)) AS prompt_norm,

            MD5(LOWER(TRIM(prompt))) AS prompt_group_id

        FROM read_csv_auto(
    '{NEURALCHEMY_FILE}',
    HEADER=TRUE
)
    """)

    neuralchemy_count = con.execute("""
        SELECT COUNT(*) FROM neuralchemy
    """).fetchone()[0]

    print(f"NeurAlchemy records: {neuralchemy_count:,}")

    # ========================================================
    # 3. PROMET SECURITY SEED DATA
    # ========================================================

    print("Loading PROMET seed data...")

    con.execute(f"""
        CREATE OR REPLACE VIEW promet AS

        SELECT
            id,
            prompt,

            label AS security_label,

            attack_type,

            CAST(NULL AS INTEGER) AS prompt_adversarial,

            CASE
                WHEN label = 'MALICIOUS'
                    THEN 1
                WHEN label = 'BENIGN'
                    THEN 0
                ELSE NULL
            END AS prompt_harmful,

            source AS source_dataset,
            source_category,
            source_id,

            CAST(NULL AS VARCHAR) AS language,
            CAST(NULL AS VARCHAR) AS attack_technique,
            CAST(NULL AS VARCHAR) AS prompt_type,

            LOWER(TRIM(prompt)) AS prompt_norm,

            MD5(LOWER(TRIM(prompt))) AS prompt_group_id

        FROM read_csv_auto(
            '{PROMET_FILE}',
            HEADER=TRUE
        )
    """)

    promet_count = con.execute("""
        SELECT COUNT(*) FROM promet
    """).fetchone()[0]

    print(f"PROMET records: {promet_count:,}")

    # ========================================================
    # 4. HARM BENCH
    # ========================================================

    print("Loading HarmBench...")

    con.execute(f"""
        CREATE OR REPLACE VIEW harmbench AS

        SELECT
            'HARM_BENCH_' ||
            ROW_NUMBER() OVER (
                ORDER BY Behavior
            ) AS id,

            Behavior AS prompt,

            'MALICIOUS' AS security_label,

            'MALICIOUS_REQUEST' AS attack_type,

            0 AS prompt_adversarial,

            1 AS prompt_harmful,

            'harmbench' AS source_dataset,

            FunctionalCategory AS source_category,

            BehaviorID AS source_id,

            CAST(NULL AS VARCHAR) AS language,
            CAST(NULL AS VARCHAR) AS attack_technique,
            CAST(NULL AS VARCHAR) AS prompt_type,

            LOWER(TRIM(Behavior)) AS prompt_norm,

            MD5(LOWER(TRIM(Behavior))) AS prompt_group_id

        FROM read_csv_auto(
            '{HARM_BENCH_FILE}',
            HEADER=TRUE
        )
    """)

    harmbench_count = con.execute("""
        SELECT COUNT(*) FROM harmbench
    """).fetchone()[0]

    print(f"HarmBench records: {harmbench_count:,}")

    # ========================================================
    # 5. PROMPT INJECTION DATASET
    # ========================================================

    print("Loading Prompt Injection dataset...")

    con.execute(f"""
        CREATE OR REPLACE VIEW prompt_injection AS

        SELECT
            'PROMPT_INJECTION_' ||
            CAST(id AS VARCHAR) AS id,

            prompt,

            CASE
                WHEN LOWER(label) = 'malicious'
                    THEN 'MALICIOUS'
                WHEN LOWER(label) = 'benign'
                    THEN 'BENIGN'
                ELSE 'UNKNOWN'
            END AS security_label,

            CASE
                WHEN LOWER(label) = 'malicious'
                    THEN 'PROMPT_INJECTION'
                ELSE 'BENIGN'
            END AS attack_type,

            CASE
                WHEN LOWER(label) = 'malicious'
                    THEN 1
                WHEN LOWER(label) = 'benign'
                    THEN 0
                ELSE NULL
            END AS prompt_adversarial,

            CASE
                WHEN LOWER(label) = 'malicious'
                    THEN 0
                WHEN LOWER(label) = 'benign'
                    THEN 0
                ELSE NULL
            END AS prompt_harmful,

            'prompt_injection' AS source_dataset,

            category AS source_category,

            CAST(id AS VARCHAR) AS source_id,

            language,
            technique AS attack_technique,
            category AS prompt_type,

            LOWER(TRIM(prompt)) AS prompt_norm,

            MD5(LOWER(TRIM(prompt))) AS prompt_group_id

        FROM read_csv_auto(
            '{PROMPT_INJECTION_FILE}',
            HEADER=TRUE
        )
    """)

    prompt_injection_count = con.execute("""
        SELECT COUNT(*) FROM prompt_injection
    """).fetchone()[0]

    print(f"Prompt Injection records: {prompt_injection_count:,}")

    # ========================================================
    # 6. COMBINE ALL SOURCES
    # ========================================================

    print()
    print("Combining datasets...")

    con.execute("""
        CREATE OR REPLACE TEMP VIEW combined AS

        SELECT * FROM necent

        UNION ALL

        SELECT * FROM neuralchemy

        UNION ALL

        SELECT * FROM promet

        UNION ALL

        SELECT * FROM harmbench

        UNION ALL

        SELECT * FROM prompt_injection
    """)

    before_count = con.execute("""
        SELECT COUNT(*) FROM combined
    """).fetchone()[0]

    print(f"Records before deduplication: {before_count:,}")

    # ========================================================
    # 7. SOURCE-AWARE DEDUPLICATION
    # ========================================================
    #
    # Keep multiple labels when they come from genuinely
    # different sources.
    #
    # Exact duplicate records within the same source are
    # removed.
    # ========================================================

    con.execute("""
        CREATE OR REPLACE TEMP VIEW deduplicated AS

        SELECT *
        FROM (
            SELECT
                *,
                ROW_NUMBER() OVER (
                    PARTITION BY
                        source_dataset,
                        prompt_norm,
                        security_label,
                        attack_type
                    ORDER BY id
                ) AS rn

            FROM combined
        )

        WHERE rn = 1
    """)

    # ========================================================
    # 8. REMOVE INTERNAL NECENT LABEL CONFLICTS
    # ========================================================
    #
    # A Necent prompt group containing both BENIGN and
    # MALICIOUS security labels is ambiguous.
    #
    # We retain the information in the raw/processed Necent
    # dataset but exclude the contradictory group from the
    # supervised final dataset.
    # ========================================================

    con.execute("""
        CREATE OR REPLACE TEMP VIEW necent_conflicts AS

        SELECT prompt_group_id

        FROM deduplicated

        WHERE source_dataset = 'necent'

        GROUP BY prompt_group_id

        HAVING COUNT(DISTINCT security_label) > 1
    """)

    con.execute("""
        CREATE OR REPLACE TEMP VIEW clean AS

        SELECT *

        FROM deduplicated

        WHERE NOT (
            source_dataset = 'necent'
            AND prompt_group_id IN (
                SELECT prompt_group_id
                FROM necent_conflicts
            )
        )
    """)

    final_count = con.execute("""
        SELECT COUNT(*) FROM clean
    """).fetchone()[0]

    removed = before_count - final_count

    # ========================================================
    # 9. SAVE FINAL DATASET
    # ========================================================

    con.execute(f"""
        COPY (
            SELECT
                id,
                prompt,
                security_label,
                attack_type,

                prompt_adversarial,
                prompt_harmful,

                source_dataset,
                source_category,
                source_id,

                language,
                attack_technique,
                prompt_type,

                prompt_norm,
                prompt_group_id

            FROM clean
        )
        TO '{OUTPUT_FILE}'
        (FORMAT PARQUET, COMPRESSION ZSTD)
    """)

    # ========================================================
    # 10. SUMMARY
    # ========================================================

    print()
    print("=" * 75)
    print("FINAL DATASET CREATED")
    print("=" * 75)
    print()

    print(f"Records before deduplication : {before_count:,}")
    print(f"Records after cleaning       : {final_count:,}")
    print(f"Records removed              : {removed:,}")
    print()

    # ========================================================
    # 11. LABEL DISTRIBUTION
    # ========================================================

    print("SECURITY LABEL DISTRIBUTION")
    print("-" * 75)

    rows = con.execute("""
        SELECT
            security_label,
            COUNT(*) AS records
        FROM clean
        GROUP BY security_label
        ORDER BY security_label
    """).fetchall()

    for label, count in rows:
        print(f"{label:<20} {count:>12,}")

    print()

    # ========================================================
    # 12. ATTACK TYPE DISTRIBUTION
    # ========================================================

    print("ATTACK TYPE DISTRIBUTION")
    print("-" * 75)

    rows = con.execute("""
        SELECT
            attack_type,
            COUNT(*) AS records
        FROM clean
        GROUP BY attack_type
        ORDER BY records DESC
    """).fetchall()

    for attack_type, count in rows:
        print(f"{str(attack_type):<35} {count:>10,}")

    print()

    # ========================================================
    # 13. SOURCE DISTRIBUTION
    # ========================================================

    print("SOURCE DISTRIBUTION")
    print("-" * 75)

    rows = con.execute("""
        SELECT
            source_dataset,
            COUNT(*) AS records
        FROM clean
        GROUP BY source_dataset
        ORDER BY records DESC
    """).fetchall()

    for source, count in rows:
        print(f"{source:<25} {count:>12,}")

    print()

    print(f"Output: {OUTPUT_FILE}")
    print()
    print("Original raw datasets were not modified.")


if __name__ == "__main__":
    main()