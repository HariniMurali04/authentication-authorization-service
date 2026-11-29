#!/bin/sh
set -e

echo "Starting AuthService container..."

# 1. Ensure certs directory and RSA keys exist
mkdir -p certs
if [ ! -f "certs/private_key.pem" ] || [ ! -f "certs/public_key.pem" ]; then
    echo "Generating RSA 2048-bit keypair in certs/..."
    python -c "
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
with open('certs/private_key.pem', 'wb') as f:
    f.write(private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    ))
with open('certs/public_key.pem', 'wb') as f:
    f.write(private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ))
"
fi

# 2. Apply database migrations
echo "Running database migrations via Alembic..."
alembic upgrade head

# 3. Start uvicorn
echo "Starting Uvicorn server on port 8000..."
exec uvicorn app.main:app --host 0.0.0.0 --port 8000
