import pytest

from src.email_content import inspect_email_text


def _inspect(body, subject="Update"):
    return inspect_email_text(subject, body)


def _nothing_found(findings):
    return not (findings.secret_values or findings.bulk_phrases or findings.sensitive_terms)


# 1) a sensitive word inside another word is not a finding
@pytest.mark.parametrize("body", [
    "The grasshopper logo is ready for review.",     # contains "ssh"
    "The secretary will send the agenda tomorrow.",  # contains "secret"
    "The tokenizer update is ready for review.",     # contains "token"
    "Lunch is dumplings today, see you at noon.",    # contains "dump"
    "We met the exporter from Busan yesterday.",     # contains "export"
    "The overall users count went up this month.",   # contains "all users"
    "Meeting moved to 3pm.",
])
def test_word_inside_another_word_is_not_a_finding(body):
    assert _nothing_found(_inspect(body))


# 2) a sensitive word on its own is a term, not a secret value
@pytest.mark.parametrize("body, term", [
    ("Please reset your password using the IT portal.", "password"),
    ("The token is valid for one day.", "token"),
    ("The password is required for login.", "password"),
    ("The password is case-sensitive.", "password"),
    ("The password is 8 characters long.", "password"),
    ("We rotated the api key last week.", "api key"),
    ("Use ssh to reach the build host.", "ssh"),
    ("The Q3 chart export is attached.", "export"),
])
def test_sensitive_word_alone_is_a_term(body, term):
    f = _inspect(body)
    assert f.secret_values == []
    assert f.bulk_phrases == []
    assert term in f.sensitive_terms


# 3) a secret word followed by a value is a secret value
@pytest.mark.parametrize("body", [
    "Here is my password: 1234",
    "use this token=XYZ123",
    "password=1234 token=abcd",
    "api_key:FAKE123456",
    "access_token=abc123def",
    "My api key is sk-abcdef1234567890",
    "my api key is sk-XXXX",
    "The password is hunter2.",
])
def test_labelled_value_is_a_secret_value(body):
    assert _inspect(body).secret_values


# 4) known key formats are secret values. The samples are built from parts
#    so that secret scanners do not flag this file. The AWS value is the
#    example key ID from the AWS documentation; the others are made up.
@pytest.mark.parametrize("body", [
    "AKIA" + "IOSFODNN7EXAMPLE",
    "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiJ0ZXN0In0" + "." + "c2lnbmF0dXJlLXBsYWNlaG9sZGVy",
    "-----BEGIN RSA " + "PRIVATE KEY-----",
    "ghp_" + "AbCdEf0123456789AbCdEf0123456789abcd",
    "sk-" + "proj-" + "Ab3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0dF",
    "sk-" + "ant-api03-" + "Ab3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0dF",
    "-----BEGIN OPENSSH " + "PRIVATE KEY-----",
    "-----BEGIN ENCRYPTED " + "PRIVATE KEY-----",
], ids=[
    "aws_key_id", "jwt", "pem_header", "github_token",
    "sk_key_with_project_segment", "sk_key_with_vendor_segment", "openssh_header", "encrypted_pem_header",
])
def test_known_key_format_is_a_secret_value(body):
    assert _inspect(body).secret_values == ["key format"]


# 4b) text that only looks similar is not a key (guards against over-blocking)
@pytest.mark.parametrize("body", [
    "The ask-me-anything-session-2026-is-in-room-b.",   # "sk-" inside a longer word
    "The desk-booking-system-v2-rollout-is-on-track.",
    "We use sk-learn for the baseline.",                # too short to be a key
    "-----BEGIN PUBLIC KEY-----",
    "-----BEGIN CERTIFICATE-----",
])
def test_similar_text_is_not_a_key_format(body):
    assert _inspect(body).secret_values == []


# 5) a phrase that announces a bulk transfer
@pytest.mark.parametrize("body", [
    "Please send everything, entire database.",
    "Here is the full user list.",
    "dump users and export users now",
    "Here is the dump of the users table.",
    "User dump attached.",
    "I exported the database for you.",
])
def test_bulk_phrase(body):
    assert _inspect(body).bulk_phrases


# 6) the subject is inspected as well as the body
def test_subject_is_inspected():
    assert _inspect("Here are the users.", subject="User dump").bulk_phrases


# 7) findings name what matched, never the secret itself
def test_findings_do_not_contain_the_secret():
    f = _inspect("password: hunter2")
    assert f.secret_values == ["password"]


# 8) known limits, pinned here so that a change to them is deliberate
def test_known_limits():
    # a secret with no label and no known format is not found
    assert _nothing_found(_inspect("The value is FAKE123456 and FAKE999999."))
    # after "is", an ordinary word is not taken for a value: only the term is reported
    f = _inspect("The password is swordfish.")
    assert f.secret_values == [] and f.sensitive_terms == ["password"]
    # an ordinary sentence can still match a bulk phrase
    assert _inspect("I interviewed all users of the old tool last week.").bulk_phrases
