from services.secret_detection import SecretDetectionService


def test_detects_plaintext_secret_value() -> None:
    detector = SecretDetectionService()
    yaml_text = """
    variables:
      clientSecret: supersecretvalue123
    """
    matches = detector.find_hardcoded_secrets(yaml_text)
    assert matches
    assert "clientSecret" in matches[0]


def test_ignores_secret_variable_reference() -> None:
    detector = SecretDetectionService()
    yaml_text = """
    variables:
      clientSecret: $(clientSecret)
    """
    matches = detector.find_hardcoded_secrets(yaml_text)
    assert matches == []
