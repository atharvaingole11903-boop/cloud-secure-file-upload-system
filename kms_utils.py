S3_BUCKET = "cloud-file-upload-atharva"
KMS_KEY_ID = "arn:aws:kms:ap-south-1:380391637731:key/83cfb881-7f02-4e4f-a5c8-b38b4eae5651"
import boto3
import base64
import logging

logger = logging.getLogger(__name__)

class KMSClient:
    def __init__(self, region_name=None):
        session = boto3.session.Session()
        self.kms = session.client('kms', region_name=region_name)

    def generate_data_key(self, key_id, key_spec='AES_256'):
        # returns (plaintext_bytes, ciphertext_blob_bytes)
        resp = self.kms.generate_data_key(KeyId=key_id, KeySpec=key_spec)
        return resp['Plaintext'], resp['CiphertextBlob']

    def decrypt_data_key(self, ciphertext_blob):
        resp = self.kms.decrypt(CiphertextBlob=ciphertext_blob)
        return resp['Plaintext']
