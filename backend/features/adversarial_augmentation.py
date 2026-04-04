# backend/features/adversarial_augmentation.py
"""
Adversarial Data Augmentation Pipeline for NeuralGuard Training.

Generates augmented phishing email variants to make the model robust to
evasion techniques. Applied during training — NOT during inference.

Augmentation types:
  1. Homoglyph substitution    — replace Latin chars with Unicode lookalikes
  2. Word reordering           — shuffle sentence-level structure
  3. Synonym replacement       — swap urgency words with synonyms
  4. Noise injection           — add random whitespace/punctuation
  5. Back-translation style    — paraphrase while preserving meaning
  6. HTML obfuscation          — split words with invisible HTML tags
  7. Zero-width chars          — insert zero-width spaces between chars
  8. URL manipulation          — variations of the phishing URL

Usage in training:
    augmenter = AdversarialAugmenter(augmentation_prob=0.3)
    augmented_texts, augmented_labels = augmenter.augment_batch(texts, labels)
"""

import re
import random
import string
from typing import Optional
from dataclasses import dataclass

random.seed(42)

# ── Substitution Tables ───────────────────────────────────────────────────────

# Latin → Cyrillic/Greek homoglyphs (commonly used in phishing)
HOMOGLYPH_TABLE = {
    "a": ["а", "α", "ɑ"],    # Cyrillic а, Greek α
    "e": ["е", "ε", "ℯ"],    # Cyrillic е, Greek ε
    "o": ["о", "ο", "0", "ℴ"],
    "i": ["і", "ι", "1", "l"],
    "c": ["с", "ϲ"],
    "p": ["р"],               # Cyrillic р
    "x": ["х"],               # Cyrillic х
    "y": ["у"],               # Cyrillic у (looks like y)
    "u": ["υ"],               # Greek υ
    "n": ["ν"],               # Greek ν
    "m": ["м"],               # Cyrillic м
    "b": ["Ь", "ƅ"],
    "g": ["ɡ"],
    "s": ["ѕ"],               # Cyrillic ѕ
    "k": ["κ"],               # Greek κ
}

# Urgency word synonyms (same meaning, different phrasing)
URGENCY_SYNONYMS = {
    "urgent":      ["critical", "time-sensitive", "important", "immediate"],
    "immediately": ["right away", "without delay", "at once", "promptly"],
    "suspended":   ["restricted", "limited", "disabled", "blocked"],
    "verify":      ["confirm", "validate", "authenticate", "review"],
    "click here":  ["tap here", "follow this link", "use this link", "proceed"],
    "account":     ["profile", "membership", "access", "subscription"],
}


@dataclass
class AugmentationResult:
    original:   str
    augmented:  str
    technique:  str
    label:      int


class AdversarialAugmenter:
    """
    Generates adversarial email variants for data augmentation.
    Designed to be called during training to expand the phishing dataset
    with evasion-style variations.
    """

    def __init__(
        self,
        augmentation_prob: float = 0.3,
        max_homoglyphs:    int   = 3,
        seed:              int   = 42,
    ):
        self.aug_prob       = augmentation_prob
        self.max_homoglyphs = max_homoglyphs
        self.rng            = random.Random(seed)

        # Available techniques with relative weights
        self.techniques = [
            ("homoglyph",       self._homoglyph_substitution,   0.20),
            ("synonym",         self._synonym_replacement,       0.25),
            ("noise",           self._noise_injection,           0.15),
            ("zero_width",      self._zero_width_insertion,      0.15),
            ("url_variation",   self._url_variation,             0.15),
            ("html_obfuscation",self._html_comment_obfuscation,  0.10),
        ]
        self._technique_names   = [t[0] for t in self.techniques]
        self._technique_fns     = [t[1] for t in self.techniques]
        self._technique_weights = [t[2] for t in self.techniques]

    def augment_batch(
        self,
        texts:  list[str],
        labels: list[int],
    ) -> tuple[list[str], list[int]]:
        """
        Augment a batch of training samples.
        Adds augmented copies of phishing emails (label=1) only.
        Legitimate emails are returned unchanged.

        Returns:
            (augmented_texts, augmented_labels) — original + augmented combined
        """
        aug_texts, aug_labels = [], []

        for text, label in zip(texts, labels):
            aug_texts.append(text)
            aug_labels.append(label)

            # Only augment phishing emails, and only with probability aug_prob
            if label == 1 and self.rng.random() < self.aug_prob:
                result = self.augment_single(text, label)
                aug_texts.append(result.augmented)
                aug_labels.append(result.label)

        return aug_texts, aug_labels

    def augment_single(
        self,
        text:      str,
        label:     int = 1,
        technique: Optional[str] = None,
    ) -> AugmentationResult:
        """
        Apply one augmentation technique to a single email text.

        Args:
            text:      Email text to augment
            label:     Ground truth label (1=phishing, 0=legit)
            technique: Force a specific technique, or None for random selection
        """
        if technique:
            idx = self._technique_names.index(technique)
            fn  = self._technique_fns[idx]
        else:
            fn = self.rng.choices(
                self._technique_fns,
                weights=self._technique_weights,
                k=1,
            )[0]
            technique = self._technique_names[self._technique_fns.index(fn)]

        augmented = fn(text)
        return AugmentationResult(
            original=text,
            augmented=augmented,
            technique=technique,
            label=label,
        )

    # ── Augmentation Functions ────────────────────────────────────────────────

    def _homoglyph_substitution(self, text: str) -> str:
        """
        Randomly replace a few Latin characters with Unicode homoglyphs.
        Limited to max_homoglyphs substitutions to avoid obviously broken text.
        """
        chars = list(text)
        substitutable = [
            (i, c) for i, c in enumerate(chars)
            if c.lower() in HOMOGLYPH_TABLE
        ]
        n_subs = min(self.rng.randint(1, self.max_homoglyphs), len(substitutable))
        chosen = self.rng.sample(substitutable, n_subs)

        for i, c in chosen:
            replacements = HOMOGLYPH_TABLE[c.lower()]
            replacement  = self.rng.choice(replacements)
            # Preserve case where possible
            if c.isupper() and replacement.upper() != replacement:
                replacement = replacement.upper()
            chars[i] = replacement

        return "".join(chars)

    def _synonym_replacement(self, text: str) -> str:
        """Replace urgency/phishing keywords with synonyms."""
        result = text
        for original, synonyms in URGENCY_SYNONYMS.items():
            if original.lower() in result.lower() and self.rng.random() < 0.5:
                synonym  = self.rng.choice(synonyms)
                # Case-insensitive replacement preserving original case
                pattern  = re.compile(re.escape(original), re.IGNORECASE)
                result   = pattern.sub(synonym, result, count=1)
        return result

    def _noise_injection(self, text: str) -> str:
        """
        Add subtle noise: random extra whitespace, stray punctuation,
        or duplicate words (mimics human typing errors).
        """
        words = text.split()
        if not words:
            return text

        technique = self.rng.choice(["whitespace", "dup_word", "stray_punct"])

        if technique == "whitespace":
            # Insert extra spaces in 2–3 places
            for _ in range(self.rng.randint(1, 3)):
                pos = self.rng.randint(0, len(words) - 1)
                words[pos] = "  " + words[pos]

        elif technique == "dup_word":
            # Duplicate one word (common typo)
            pos = self.rng.randint(0, len(words) - 1)
            words.insert(pos, words[pos])

        elif technique == "stray_punct":
            # Add a stray punctuation mark inside a word
            pos = self.rng.randint(0, len(words) - 1)
            word = words[pos]
            if len(word) > 3:
                insert_at = self.rng.randint(1, len(word) - 1)
                punct     = self.rng.choice([".", "-", "_"])
                words[pos] = word[:insert_at] + punct + word[insert_at:]

        return " ".join(words)

    def _zero_width_insertion(self, text: str) -> str:
        """
        Insert zero-width spaces (U+200B) between characters of key words.
        These are invisible in display but break text matching.
        """
        ZWS = "\u200b"  # zero-width space
        target_words = ["paypal", "microsoft", "google", "bank", "account", "verify"]

        for word in target_words:
            if word in text.lower():
                obfuscated = ZWS.join(list(word))
                # Case-insensitive replacement
                pattern = re.compile(re.escape(word), re.IGNORECASE)
                text    = pattern.sub(obfuscated, text, count=1)
                break   # Only obfuscate one word per augmentation

        return text

    def _url_variation(self, text: str) -> str:
        """
        Modify URLs in the text with common evasion variations:
        - Add tracking parameters
        - Use URL encoding for key characters
        - Add subdirectory noise
        - Change TLD slightly
        """
        URL_RE = re.compile(r"https?://[^\s\"'<>]+")
        urls   = URL_RE.findall(text)

        if not urls:
            return text

        url     = self.rng.choice(urls)
        variant = self._vary_url(url)
        return text.replace(url, variant, 1)

    def _vary_url(self, url: str) -> str:
        """Apply one URL evasion variation."""
        variations = [
            # Add random tracking param
            lambda u: u + (("&" if "?" in u else "?") + f"ref={self.rng.randint(1000,9999)}"),
            # Encode a character in the path
            lambda u: u.replace("a", "%61", 1) if "a" in u else u,
            # Add double slash in path
            lambda u: re.sub(r"(https?://[^/]+/)", r"\1./", u, count=1),
        ]
        return self.rng.choice(variations)(url)

    def _html_comment_obfuscation(self, text: str) -> str:
        """
        Split words with HTML comments (<!-- -->) to break keyword matching.
        Effective against text-based classifiers that don't strip HTML.
        """
        target_words = ["urgent", "verify", "suspended", "immediately", "click"]

        for word in target_words:
            if word.lower() in text.lower():
                # Split word: "verify" → "ver<!-- -->ify"
                split_at    = len(word) // 2
                obfuscated  = word[:split_at] + "<!-- -->" + word[split_at:]
                pattern     = re.compile(re.escape(word), re.IGNORECASE)
                text        = pattern.sub(obfuscated, text, count=1)
                break

        return text

    def get_stats(self, results: list[AugmentationResult]) -> dict:
        """Return statistics about augmentation technique usage."""
        from collections import Counter
        technique_counts = Counter(r.technique for r in results)
        return {
            "total_augmented": len(results),
            "technique_distribution": dict(technique_counts),
        }
