from unittest import mock
import pytest

from presidio_anonymizer.operators import Encrypt, AESCipher
from presidio_anonymizer.entities import InvalidParamError
from presidio_anonymizer.operators import OperatorType


# ---------- Tests for operate() ----------

@mock.patch.object(AESCipher, "encrypt")
def test_given_anonymize_then_aes_encrypt_called_and_its_result_is_returned(
    mock_encrypt,
):
    expected_anonymized_text = "encrypted_text"
    mock_encrypt.return_value = expected_anonymized_text

    anonymized_text = Encrypt().operate(text="text", params={"key": "key"})

    assert anonymized_text == expected_anonymized_text


@mock.patch.object(AESCipher, "encrypt")
def test_given_anonymize_with_bytes_key_then_aes_encrypt_result_is_returned(
    mock_encrypt,
):
    expected_anonymized_text = "encrypted_text"
    mock_encrypt.return_value = expected_anonymized_text

    anonymized_text = Encrypt().operate(
        text="text",
        params={"key": b"1111111111111111"}
    )

    assert anonymized_text == expected_anonymized_text


# ---------- Tests for validate() ----------

def test_given_verifying_an_valid_length_key_no_exceptions_raised():
    Encrypt().validate(params={"key": "128bitslengthkey"})


def test_given_verifying_an_valid_length_bytes_key_no_exceptions_raised():
    Encrypt().validate(params={"key": b"1111111111111111"})


def test_given_verifying_an_invalid_length_key_then_ipe_raised():
    with pytest.raises(
        InvalidParamError,
        match="Invalid input, key must be of length 128, 192 or 256 bits",
    ):
        Encrypt().validate(params={"key": "key"})


@mock.patch.object(AESCipher, "is_valid_key_size")
def test_given_verifying_an_invalid_length_bytes_key_then_ipe_raised(mock_is_valid_key_size):
    # Force the validation to fail
    mock_is_valid_key_size.return_value = False

    with pytest.raises(
        InvalidParamError,
        match="Invalid input, key must be of length 128, 192 or 256 bits",
    ):
        Encrypt().validate(params={"key": b"1111111111111111"})


# ---------- Parametrized test for valid key sizes (Task 4) ----------

@pytest.mark.parametrize(
    "key",
    [
        "A" * 16,   # 128-bit string
        "B" * 24,   # 192-bit string
        "C" * 32,   # 256-bit string
        b"A" * 16,  # 128-bit bytes
        b"B" * 24,  # 192-bit bytes
        b"C" * 32,  # 256-bit bytes
    ],
)
def test_valid_keys(key):
    # ✅ Check that the key type is valid
    assert isinstance(key, (str, bytes))

    # validate should not raise any exception for valid key sizes
    Encrypt().validate(params={"key": key})


# ---------- Tests for operator_name and operator_type ----------

def test_operator_name():
    encrypt = Encrypt()
    assert encrypt.operator_name() == "encrypt"


def test_operator_type():
    encrypt = Encrypt()
    assert encrypt.operator_type() == OperatorType.Anonymize
