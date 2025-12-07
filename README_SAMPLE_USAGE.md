# Sample usage snippets

## Generate key
from cryptography.fernet import Fernet
print(Fernet.generate_key().decode())

## Upload encrypted
python3 main.py upload --bucket my-bucket --key-path uploads/hello.txt ./hello.txt --encrypt

## Download & decrypt
python3 main.py download --bucket my-bucket --key-path uploads/hello.txt ./hello-downloaded.txt --decrypt
