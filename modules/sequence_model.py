from collections import Counter


def extract(logs: list[str]) -> list[tuple[str, ...]]:
    """
    Convert raw behavioral logs into n-gram sequences

    Args:
        logs: List of behavioral event strings

    Returns:
        list: N-gram sequences (tuples)
    """
    print("→ Generating behavior sequences (2-gram and 3-gram).")

    if not logs:
        print("  ⚠ No logs provided, returning empty sequences")
        return []

    # Generate n-grams of different sizes
    bigrams = _generate_ngrams(logs, n=2)
    trigrams = _generate_ngrams(logs, n=3)

    # Combine all sequences
    all_sequences = bigrams + trigrams

    # Identify suspicious patterns
    suspicious = _identify_suspicious_patterns(all_sequences, logs)

    # Calculate statistics
    stats = _calculate_sequence_stats(all_sequences, logs)

    print(f"  ✓ Generated {len(bigrams)} bigrams, {len(trigrams)} trigrams")
    print(f"  ✓ Total sequences: {len(all_sequences)}")
    print(f"  ✓ Unique patterns: {stats['unique_count']}")

    if suspicious:
        print(f"  ⚠ Suspicious patterns detected: {len(suspicious)}")
        for pattern in suspicious[:3]:  # Show first 3
            print(f"    • {' → '.join(pattern)}")

    return all_sequences


def _generate_ngrams(sequence: list[str], n: int) -> list[tuple[str, ...]]:
    """
    Generate n-grams from a sequence

    Args:
        sequence: List of events
        n: Size of n-grams

    Returns:
        list: N-gram tuples
    """
    if len(sequence) < n:
        return []

    ngrams = []
    for i in range(len(sequence) - n + 1):
        ngrams.append(tuple(sequence[i : i + n]))

    return ngrams


def _identify_suspicious_patterns(
    sequences: list[tuple], logs: list[str]
) -> list[tuple]:
    """
    Identify known suspicious behavioral patterns

    Returns:
        list: Suspicious sequence tuples
    """
    suspicious = []

    # Define suspicious patterns
    suspicious_patterns = [
        # Data exfiltration patterns
        ("READ_CONTACTS", "CONNECT_REMOTE_SERVER"),
        ("READ_CONTACTS", "CONNECT_NETWORK"),
        ("ACCESS_SMS", "CONNECT_REMOTE_SERVER"),
        ("ACCESS_LOCATION", "CONNECT_REMOTE_SERVER"),
        ("ACCESS_CAMERA", "CONNECT_NETWORK"),
        # Multi-step patterns (3-grams)
        ("READ_CONTACTS", "ACCESS_NETWORK_STATE", "CONNECT_REMOTE_SERVER"),
        ("ACCESS_LOCATION", "ACCESS_NETWORK_STATE", "CONNECT_NETWORK"),
        ("ACCESS_SMS", "ACCESS_NETWORK_STATE", "CONNECT_REMOTE_SERVER"),
        # Privacy invasion patterns
        ("ACCESS_PHONE_STATE", "CONNECT_NETWORK"),
        ("READ_CONTACTS", "ACCESS_LOCATION", "CONNECT_NETWORK"),
    ]

    for seq in sequences:
        if seq in suspicious_patterns:
            suspicious.append(seq)

    return suspicious


def _calculate_sequence_stats(sequences: list[tuple], logs: list[str]) -> dict:
    """Calculate statistics about the sequences"""

    # Count unique sequences
    unique_count = len(set(sequences))

    # Count frequency of each sequence
    sequence_counts = Counter(sequences)
    most_common = sequence_counts.most_common(5)

    # Identify most frequent events
    event_counts = Counter(logs)

    # Calculate diversity (unique sequences / total sequences)
    diversity = unique_count / len(sequences) if sequences else 0

    return {
        "total_sequences": len(sequences),
        "unique_count": unique_count,
        "diversity_score": round(diversity, 3),
        "most_common": most_common,
        "event_distribution": dict(event_counts),
        "sequence_length": len(logs),
    }


def get_sequence_features(sequences: list[tuple]) -> dict:
    """
    Extract numerical features from sequences for ML models

    Args:
        sequences: List of sequence tuples

    Returns:
        dict: Feature dictionary
    """
    if not sequences:
        return {
            "sequence_count": 0,
            "unique_count": 0,
            "diversity_score": 0,
            "has_contacts_network": 0,
            "has_location_network": 0,
            "has_sms_network": 0,
            "avg_sequence_length": 0,
            "suspicious_pattern_count": 0,
        }

    # Count specific patterns
    has_contacts_network = any(
        "READ_CONTACTS" in seq and "CONNECT" in str(seq) for seq in sequences
    )

    has_location_network = any(
        "LOCATION" in str(seq) and "CONNECT" in str(seq) for seq in sequences
    )

    has_sms_network = any(
        "SMS" in str(seq) and "CONNECT" in str(seq) for seq in sequences
    )

    # Count suspicious patterns
    suspicious = _identify_suspicious_patterns(sequences, [])

    # Calculate average sequence length
    avg_length = sum(len(seq) for seq in sequences) / len(sequences)

    return {
        "sequence_count": len(sequences),
        "unique_count": len(set(sequences)),
        "diversity_score": len(set(sequences)) / len(sequences),
        "has_contacts_network": 1 if has_contacts_network else 0,
        "has_location_network": 1 if has_location_network else 0,
        "has_sms_network": 1 if has_sms_network else 0,
        "avg_sequence_length": round(avg_length, 2),
        "suspicious_pattern_count": len(suspicious),
    }
