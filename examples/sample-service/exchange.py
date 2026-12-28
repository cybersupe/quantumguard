from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey


def hybrid_keys():
    return X25519PrivateKey.generate(), MLKEM768PrivateKey.generate()
