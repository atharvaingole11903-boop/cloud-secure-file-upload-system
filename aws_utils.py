S3_BUCKET = "cloud-file-upload-atharva"
KMS_KEY_ID = "arn:aws:kms:ap-south-1:380391637731:key/83cfb881-7f02-4e4f-a5c8-b38b4eae5651"
import boto3
import botocore
import logging
import os
import math
import tempfile
import struct
import base64

from kms_utils import KMSClient
from cryptography.fernet import Fernet

logger = logging.getLogger(__name__)

MIN_MULTIPART_SIZE = 5 * 1024 * 1024  # 5MB
PART_SIZE = 8 * 1024 * 1024  # 8MB parts for multipart uploads

class S3Client:
    def __init__(self, region_name=None):
        session = boto3.session.Session()
        self.s3 = session.client('s3', region_name=region_name)
        self.kms = KMSClient(region_name=region_name)

    def upload_file(self, bucket, key, local_path):
        try:
            self.s3.upload_file(local_path, bucket, key)
        except botocore.exceptions.ClientError as e:
            logger.exception('Failed uploading file: %s', e)
            raise

    def upload_bytes(self, bucket, key, data_bytes, metadata=None):
        extra = {}
        if metadata:
            extra['Metadata'] = metadata
        try:
            self.s3.put_object(Bucket=bucket, Key=key, Body=data_bytes, **extra)
        except botocore.exceptions.ClientError as e:
            logger.exception('Failed put_object: %s', e)
            raise

    def download_bytes_with_metadata(self, bucket, key):
        try:
            resp = self.s3.get_object(Bucket=bucket, Key=key)
            body = resp['Body'].read()
            metadata = resp.get('Metadata', {})
            return body, metadata
        except botocore.exceptions.ClientError as e:
            logger.exception('Failed get_object: %s', e)
            raise

    def upload_file_multipart(self, bucket, key, local_path, kms_key_id=None):
        filesize = os.path.getsize(local_path)
        use_multipart = filesize >= MIN_MULTIPART_SIZE
        metadata = {}
        temp_encrypted = None

        # If envelope encryption requested, create a temporary encrypted file stream.
        if kms_key_id:
            logger.info('Envelope encryption requested with KMS key %s', kms_key_id)
            plaintext_key, ciphertext_blob = self.kms.generate_data_key(kms_key_id)
            # create fernet key from raw plaintext AES key
            fernet_key = base64.urlsafe_b64encode(plaintext_key)
            f = Fernet(fernet_key)
            # create temp file to hold encrypted version (streaming)
            fd, temp_encrypted = tempfile.mkstemp(prefix='enc_', suffix='.bin')
            os.close(fd)
            logger.info('Encrypting to temp file %s', temp_encrypted)
            with open(local_path, 'rb') as r, open(temp_encrypted, 'wb') as w:
                # For each plaintext chunk, write 8-byte length then token bytes.
                while True:
                    chunk = r.read(PART_SIZE)
                    if not chunk:
                        break
                    token = f.encrypt(chunk)
                    w.write(struct.pack('>Q', len(token)))
                    w.write(token)
            metadata['encrypted'] = 'true'
            metadata['kms_ciphertext'] = base64.b64encode(ciphertext_blob).decode('utf-8')
            # switch to encrypted file for upload
            upload_path = temp_encrypted
            filesize = os.path.getsize(upload_path)
            use_multipart = filesize >= MIN_MULTIPART_SIZE
        else:
            upload_path = local_path

        if not use_multipart:
            # small file: single put_object
            logger.info('Uploading small file as single put_object')
            with open(upload_path, 'rb') as fobj:
                body = fobj.read()
            self.upload_bytes(bucket, key, body, metadata=metadata or None)
        else:
            logger.info('Starting multipart upload for %s (%d bytes)', key, filesize)
            mpu = self.s3.create_multipart_upload(Bucket=bucket, Key=key, Metadata=metadata or {})
            upload_id = mpu['UploadId']
            parts = []
            try:
                part_number = 1
                with open(upload_path, 'rb') as fobj:
                    while True:
                        data = fobj.read(PART_SIZE)
                        if not data:
                            break
                        resp = self.s3.upload_part(Bucket=bucket, Key=key, PartNumber=part_number,
                                                  UploadId=upload_id, Body=data)
                        parts.append({'ETag': resp['ETag'], 'PartNumber': part_number})
                        logger.info('Uploaded part %d, etag=%s', part_number, resp['ETag'])
                        part_number += 1
                self.s3.complete_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id,
                                                  MultipartUpload={'Parts': parts})
                logger.info('Completed multipart upload %s/%s', bucket, key)
            except Exception:
                logger.exception('Multipart upload failed, aborting')
                self.s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id)
                raise
            finally:
                if temp_encrypted:
                    try:
                        os.remove(temp_encrypted)
                    except Exception:
                        pass

    def download_file(self, bucket, key, dest_path):
        # Download object to dest_path; if encrypted with KMS, decrypt streamingly.
        try:
            resp = self.s3.get_object(Bucket=bucket, Key=key)
            metadata = resp.get('Metadata', {})
            body = resp['Body'].read()
            if metadata.get('encrypted') == 'true' and metadata.get('kms_ciphertext'):
                logger.info('Object is envelope-encrypted; decrypting using KMS')
                ciphertext_blob = base64.b64decode(metadata['kms_ciphertext'])
                plaintext_key = self.kms.decrypt_data_key(ciphertext_blob)
                fernet_key = base64.urlsafe_b64encode(plaintext_key)
                f = Fernet(fernet_key)
                # The encrypted body is a sequence of: [8-byte length][token][8-byte length][token]...
                import io, struct
                buf = io.BytesIO(body)
                with open(dest_path, 'wb') as w:
                    while True:
                        len_bytes = buf.read(8)
                        if not len_bytes:
                            break
                        (tlen,) = struct.unpack('>Q', len_bytes)
                        token = buf.read(tlen)
                        dec = f.decrypt(token)
                        w.write(dec)
                logger.info('Decrypted and wrote to %s', dest_path)
            else:
                # not encrypted
                with open(dest_path, 'wb') as w:
                    w.write(body)
                logger.info('Wrote object to %s', dest_path)
        except botocore.exceptions.ClientError as e:
            logger.exception('Failed to download object: %s', e)
            raise
