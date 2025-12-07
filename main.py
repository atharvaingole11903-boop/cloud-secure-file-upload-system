#!/usr/bin/env python3
import argparse
import os
import logging
from aws_utils import S3Client
from crypto_utils import CryptoManager

logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
logger = logging.getLogger(__name__)

def upload(args):
    s3 = S3Client()
    cm = CryptoManager(os.environ.get('FERNET_KEY'))
    local_path = args.local_path
    key_path = args.key_path
    if args.encrypt:
        logger.info('Encrypting file before upload...')
        encrypted = cm.encrypt_file_to_bytes(local_path)
        s3.upload_bytes(args.bucket, key_path, encrypted, metadata={'encrypted':'true'})
        logger.info('Uploaded encrypted object %s/%s', args.bucket, key_path)
    else:
        s3.upload_file(args.bucket, key_path, local_path)
        logger.info('Uploaded object %s/%s', args.bucket, key_path)

def download(args):
    s3 = S3Client()
    cm = CryptoManager(os.environ.get('FERNET_KEY'))
    dest = args.dest_path
    key_path = args.key_path
    obj, metadata = s3.download_bytes_with_metadata(args.bucket, key_path)
    if metadata.get('encrypted') == 'true' or args.decrypt:
        if not cm.key:
            raise RuntimeError('FERNET_KEY not set; cannot decrypt.')
        logger.info('Decrypting downloaded data...')
        cm.decrypt_bytes_to_file(obj, dest)
        logger.info('Wrote decrypted file to %s', dest)
    else:
        with open(dest, 'wb') as f:
            f.write(obj)
        logger.info('Wrote file to %s', dest)

def main():
    parser = argparse.ArgumentParser(prog='cloud-secure-file')
    sub = parser.add_subparsers(dest='cmd')

    p_up = sub.add_parser('upload', help='Upload a file')
    p_up.add_argument('--bucket', required=True)
    p_up.add_argument('--key-path', required=True)
    p_up.add_argument('local_path')
    p_up.add_argument('--encrypt', action='store_true')

    p_down = sub.add_parser('download', help='Download a file')
    p_down.add_argument('--bucket', required=True)
    p_down.add_argument('--key-path', required=True)
    p_down.add_argument('dest_path')
    p_down.add_argument('--decrypt', action='store_true')

    args = parser.parse_args()
    if args.cmd == 'upload':
        upload(args)
    elif args.cmd == 'download':
        download(args)
    else:
        parser.print_help()

if __name__ == '__main__':
    main()
