# improved_password_checker.py
import math
import re

# small sample blacklist (you can expand this file or load from a list)
COMMON_PASSWORDS = {
    "123456", "password", "123456789", "12345678", "qwerty", "abc123",
    "111111", "1234567", "iloveyou", "admin", "welcome", "letmein"
}

def char_pool_size(password: str) -> int:
    """Estimate pool size based on character classes used."""
    pool = 0
    if re.search(r"[a-z]", password):
        pool += 26
    if re.search(r"[A-Z]", password):
        pool += 26
    if re.search(r"[0-9]", password):
        pool += 10
    # common special characters set size (approx)
    if re.search(r"[!@#$%^&*(),.?\":{}|<>_\-+=/\\\[\];']", password):
        pool += 32
    return pool if pool > 0 else 1

def estimate_entropy(password: str) -> float:
    """Estimate Shannon entropy in bits using pool_size^length -> bits = len*log2(pool)."""
    pool = char_pool_size(password)
    return len(password) * math.log2(pool)

def has_repeated_sequence(password: str) -> bool:
    """Basic check for repeated sequences like 'abcabc' or long repeated char 'aaaa'."""
    # repeated char
    if re.search(r"(.)\1\1", password):  # three same chars in a row
        return True
    # repeated substring pattern (very simple)
    for size in range(2, min(6, len(password)//2 + 1)):
        for i in range(len(password) - 2*size + 1):
            if password[i:i+size] == password[i+size:i+2*size]:
                return True
    return False

def score_and_feedback(password: str):
    """Return score (0-100), label and suggestions."""
    lower_pw = password.lower().strip()

    # immediate fail if in common list
    if lower_pw in COMMON_PASSWORDS:
        return {
            "score": 5,
            "label": "Very Weak",
            "entropy": estimate_entropy(password),
            "suggestions": ["This password is commonly used — don't use it."]
        }

    entropy = estimate_entropy(password)
    suggestions = []

    # entropy-based scoring (simple mapping)
    # <28 bits = very weak, 28-35 weak, 36-59 fair, 60-127 strong, 128+ very strong
    if entropy < 28:
        label = "Very Weak"
        score = 10
        suggestions.append("Make it longer (>= 12 chars).")
    elif entropy < 36:
        label = "Weak"
        score = 30
        suggestions.append("Add more different character types (upper/lower/digits/symbols).")
    elif entropy < 60:
        label = "Fair"
        score = 55
        suggestions.append("Use a longer passphrase or add symbols and numbers.")
    elif entropy < 128:
        label = "Strong"
        score = 80
    else:
        label = "Very Strong"
        score = 95

    # deductions for bad patterns
    if has_repeated_sequence(password):
        score -= 20
        suggestions.append("Avoid repeated sequences or repeated characters (e.g., 'aaaa', 'abcabc').")

    if password.isdigit() or password.isalpha():
        score -= 10
        suggestions.append("Mix letters and numbers and symbols; don't use only letters or only numbers.")

    # encourage passphrases
    if len(password) >= 20:
        suggestions.append("Nice — long passphrase is good!")

    # remove duplicates and clamp score
    suggestions = list(dict.fromkeys(suggestions))
    score = max(0, min(100, score))

    return {
        "score": score,
        "label": label,
        "entropy": round(entropy, 2),
        "suggestions": suggestions
    }

if __name__ == "__main__":
    while True:
        pw = input("Enter password (or 'exit'): ")
        if pw.lower() in ("exit", "quit"):
            break
        result = score_and_feedback(pw)
        print(f"Label: {result['label']}")
        print(f"Estimated Entropy: {result['entropy']} bits")
        print(f"Score (0-100): {result['score']}")
        if result['suggestions']:
            print("Suggestions:")
            for s in result['suggestions']:
                print(" -", s)
        print("-" * 40)
