"""Tests for custom Presidio recognizers."""
import pytest
import yaml, os
from app.pii.presidio_custom import PresidioEngine


def get_engine():
    cfg_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "config", "gateway_config.yaml")
    with open(cfg_path) as f:
        config = yaml.safe_load(f)
    return PresidioEngine(config)


def test_api_key_openai_detected():
    engine = get_engine()
    result = engine.analyze("Use sk-abcdefghijklmnopqrstuvwxyz1234567890 for the call.")
    types = [e["entity_type"] for e in result.entities_found]
    assert "CUSTOM_API_KEY" in types


def test_api_key_aws_detected():
    engine = get_engine()
    result = engine.analyze("AWS key: AKIAIOSFODNN7EXAMPLE")
    types = [e["entity_type"] for e in result.entities_found]
    assert "CUSTOM_API_KEY" in types


def test_internal_id_roll_number():
    engine = get_engine()
    result = engine.analyze("Student FA22-BSE-067 submitted the assignment.")
    types = [e["entity_type"] for e in result.entities_found]
    assert "CUSTOM_INTERNAL_ID" in types


def test_cnic_dashed_detected():
    engine = get_engine()
    result = engine.analyze("Please verify CNIC 35202-1234567-9 for this applicant.")
    types = [e["entity_type"] for e in result.entities_found]
    assert "CUSTOM_CNIC" in types


def test_email_detected_and_masked():
    engine = get_engine()
    result = engine.analyze("Contact us at support@example.com for help.")
    types = [e["entity_type"] for e in result.entities_found]
    assert "EMAIL_ADDRESS" in types
    assert "<EMAIL>" in result.anonymized_text


def test_composite_person_email():
    engine = get_engine()
    result = engine.analyze("Forward this to Jane Doe at jane.doe@company.com")
    assert result.composite.is_composite_risk is True


def test_no_pii_clean():
    engine = get_engine()
    result = engine.analyze("What is the square root of sixteen?")
    assert len(result.entities_found) == 0
