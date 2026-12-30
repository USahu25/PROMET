import re
import unicodedata


def clean_prompt(prompt: str) -> str:
    """
    Basic prompt cleaning and normalization.

    The original prompt is never modified.
    """

    if not isinstance(prompt, str):
        raise TypeError("Prompt must be a string")

    # Unicode normalization
    prompt = unicodedata.normalize("NFKC", prompt)

    # Convert to lowercase
    prompt = prompt.lower()

    # Replace multiple whitespace characters with one space
    prompt = re.sub(r"\s+", " ", prompt)

    # Remove leading and trailing whitespace
    prompt = prompt.strip()

    return prompt


def preprocess_prompt(prompt: str) -> dict:
    """
    Generate the preprocessing output used by PROMET.
    """

    cleaned_prompt = clean_prompt(prompt)

    return {
        "original_prompt": prompt,
        "cleaned_prompt": cleaned_prompt,
        "character_count": len(prompt),
        "word_count": len(cleaned_prompt.split())
    }