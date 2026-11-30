"""
This is the whole cryptography engine:
1- Cryptography helper functions for field encryption and pseudonymization.
2- Uses AES-256-GCM for encryption and HMAC-SHA256 for deterministic pseudonyms.
"""

import hmac
import hashlib
import json
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from app.config import FieldEncryptionKeyHex, PseudonymKeyHex


def GeneratePseudonym(SubjectIdentifier, KeyHex=None):
    ActiveKey = bytes.fromhex(KeyHex if KeyHex is not None else PseudonymKeyHex)
    IdentifierBytes = SubjectIdentifier.strip().encode("utf-8")
    
    HashCalculator = hmac.new(ActiveKey, IdentifierBytes, hashlib.sha256)
    FullDigest = HashCalculator.hexdigest()
    
    # We take the first 32 characters for a clean, human-readable ID
    return "SUBJ-" + FullDigest[:16].upper()


def EncryptText(PlainContent, KeyHex=None):
    ActiveKey = bytes.fromhex(KeyHex if KeyHex is not None else FieldEncryptionKeyHex)
    AesHelper = AESGCM(ActiveKey)
    
    # 12-byte nonce is standard for AES-GCM
    RandomNonce = os.urandom(12)
    DataBytes = PlainContent.encode("utf-8")
    
    EncryptedBytes = AesHelper.encrypt(RandomNonce, DataBytes, None)
    
    return EncryptedBytes.hex(), RandomNonce.hex()


def DecryptText(CiphertextHex, NonceHex, KeyHex=None):
    ActiveKey = bytes.fromhex(KeyHex if KeyHex is not None else FieldEncryptionKeyHex)
    AesHelper = AESGCM(ActiveKey)
    
    EncryptedBytes = bytes.fromhex(CiphertextHex)
    NonceBytes = bytes.fromhex(NonceHex)
    
    DecryptedBytes = AesHelper.decrypt(NonceBytes, EncryptedBytes, None)
    return DecryptedBytes.decode("utf-8")



def ComputeContentFingerprint(FieldsDict, KeyHex=None):
    """
    Keyed fingerprint (HMAC-SHA256) of a submission's content, used to detect duplicate submissions (bug M1).
    It is keyed, so the fingerprint cannot be used to guess the clinical notes it covers.
    """
    ActiveKey = bytes.fromhex(KeyHex if KeyHex is not None else PseudonymKeyHex)
    Canonical = json.dumps(FieldsDict, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(ActiveKey, b"submission-fingerprint|" + Canonical, hashlib.sha256).hexdigest()


def SubmissionFingerprint(PseudonymId, Purpose, ConsentVersion, Age, ZipCode, Gender, ClinicalNotes):
    # The exact set of fields that make two submissions "the same" (shared by the API and the seed script)
    return ComputeContentFingerprint({
        "PseudonymId": PseudonymId,
        "Purpose": Purpose,
        "ConsentVersion": ConsentVersion,
        "Age": Age,
        "ZipCode": ZipCode,
        "Gender": Gender,
        "ClinicalNotes": ClinicalNotes,
    })
