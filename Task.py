import os
from typing import Tuple, Dict, Any

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from kyber_py.kyber import Kyber768
from nacl.bindings import (
    crypto_aead_xchacha20poly1305_ietf_encrypt,
    crypto_aead_xchacha20poly1305_ietf_decrypt,
    crypto_aead_xchacha20poly1305_ietf_NPUBBYTES,
    crypto_aead_xchacha20poly1305_ietf_ABYTES
)


class HybridCrypto:
    SHARED_SECRET_SIZE = 32
    NONCE_SIZE = 24

    def generate_keypair(self) -> Dict[str, Any]:
        print("Генерация X25519 ключей")
        x25519_priv = X25519PrivateKey.generate()
        x25519_pub = x25519_priv.public_key()
        print("X25519 ключи сгенерированы")

        print("Генерация Kyber768 ключей")
        pk, sk = Kyber768.keygen()
        print("Kyber768 ключи сгенерированы")

        return {
            'x25519_private': x25519_priv,
            'x25519_public': x25519_pub,
            'kyber_public': pk,
            'kyber_secret': sk
        }

    def encapsulate_shared_secret(self, peer_x25519_pub, peer_kyber_pub):
        print("Инкапсуляция X25519")

        # 1. X25519
        my_x25519_priv = X25519PrivateKey.generate()
        my_x25519_pub = my_x25519_priv.public_key()
        x25519_shared = my_x25519_priv.exchange(peer_x25519_pub)
        print(f"X25519 shared secret: {len(x25519_shared)} байт")

        print("Инкапсуляция Kyber768")

        # 2. Kyber768
        kyber_shared, kyber_ct = Kyber768.encaps(peer_kyber_pub)
        print(f"Kyber768 shared secret: {len(kyber_shared)} байт")
        print(f"Kyber768 ciphertext: {len(kyber_ct)} байт")

        # 3. HKDF
        print("Derive master key через HKDF-SHA256")
        combined_secret = x25519_shared + bytes(kyber_shared)
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=self.SHARED_SECRET_SIZE,
            salt=None,
            info=b'hybrid-key-derivation'
        )
        master_key = hkdf.derive(combined_secret)
        print(f"Master key: {len(master_key)} байт (256 бит)")

        pub_bytes = my_x25519_pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return master_key, pub_bytes, kyber_ct

    def decapsulate_shared_secret(self, sender_x25519_pub_bytes, kyber_ct, my_x25519_priv, my_kyber_sk):
        print("Декапсуляция X25519")

        # 1. X25519
        sender_pub = X25519PublicKey.from_public_bytes(sender_x25519_pub_bytes)
        x25519_shared = my_x25519_priv.exchange(sender_pub)
        print(f"X25519 shared secret: {len(x25519_shared)} байт")

        # 2. Kyber768
        print("Декапсуляция Kyber768")
        kyber_shared = Kyber768.decaps(my_kyber_sk, kyber_ct)
        print(f"Kyber768 shared secret: {len(kyber_shared)} байт")

        # 3. HKDF
        print("Derive master key через HKDF-SHA256")
        combined_secret = x25519_shared + bytes(kyber_shared)
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=self.SHARED_SECRET_SIZE,
            salt=None,
            info=b'hybrid-key-derivation'
        )
        master_key = hkdf.derive(combined_secret)
        print(f"Master key: {len(master_key)} байт (256 бит)")

        return master_key

    def encrypt(self, message: bytes, peer_x25519_pub, peer_kyber_pub):
        print("ШИФРОВАНИЕ")
        master_key, x25519_pub_bytes, kyber_ct = self.encapsulate_shared_secret(peer_x25519_pub, peer_kyber_pub)

        print(f"Генерация nonce ({self.NONCE_SIZE} байт = {self.NONCE_SIZE * 8} бит)")
        nonce = os.urandom(crypto_aead_xchacha20poly1305_ietf_NPUBBYTES)
        print(f"Nonce сгенерирован")

        print(f"Шифрование через XChaCha20-Poly1305")
        encrypted = crypto_aead_xchacha20poly1305_ietf_encrypt(
            message,
            None,
            nonce,
            master_key
        )
        print(f"Сообщение зашифровано")
        print(
            f"Размер шифротекста: {len(encrypted)} байт (включая {crypto_aead_xchacha20poly1305_ietf_ABYTES} байт тега)")

        return {
            'x25519_public': x25519_pub_bytes,
            'kyber_ciphertext': kyber_ct,
            'ciphertext': encrypted,
            'nonce': nonce
        }

    def decrypt(self, data, my_x25519_priv, my_kyber_sk):
        print("РАСШИФРОВКА")
        master_key = self.decapsulate_shared_secret(
            data['x25519_public'], data['kyber_ciphertext'], my_x25519_priv, my_kyber_sk
        )

        print(f"Расшифровка через XChaCha20-Poly1305")
        try:
            decrypted = crypto_aead_xchacha20poly1305_ietf_decrypt(
                data['ciphertext'],
                None,
                data['nonce'],
                master_key
            )
            print(f"Сообщение расшифровано")
            return decrypted
        except Exception as e:
            print(f"Ошибка расшифровки: {e}")
            raise


if __name__ == "__main__":

    print(" ГИБРИДНОЕ ШИФРОВАНИЕ")

    print(" XChaCha20-Poly1305 + X25519 + Kyber768\n")

    crypto = HybridCrypto()

    print("1. Генерация ключей получателя")
    print("-" * 40)
    receiver = crypto.generate_keypair()
    print("Все ключи успешно сгенерированы\n")

    msg = b"Some message"
    print(f"2. Исходное сообщение")
    print("-" * 40)
    print(f"   Текст: {msg.decode('utf-8')}")
    print(f"   Размер: {len(msg)} байт\n")

    print("3. Шифрование сообщения")
    print("-" * 40)
    enc_data = crypto.encrypt(msg, receiver['x25519_public'], receiver['kyber_public'])
    print(f"\nШифрование завершено")
    print(f"X25519 public key: {len(enc_data['x25519_public'])} байт")
    print(f"Kyber ciphertext: {len(enc_data['kyber_ciphertext'])} байт")
    print(f"Nonce: {len(enc_data['nonce'])} байт (192 бита)")
    print(f"Ciphertext: {len(enc_data['ciphertext'])} байт")

    print("\n\n4. Расшифровка сообщения")
    print("-" * 40)
    try:
        decrypted = crypto.decrypt(enc_data, receiver['x25519_private'], receiver['kyber_secret'])

        print("\n========================================")
        print("Результат")
        print(f"Исходное сообщение:       '{msg.decode('utf-8')}'")
        print(f"Расшифрованное сообщение: '{decrypted.decode('utf-8')}'")
        print(f"\nСовпадение: {msg == decrypted}")

        if msg == decrypted:
            print("\nГибридное шифрование работает корректно")
        else:
            print("\nСообщения не совпадают")

    except Exception as e:
        print(f"\nОшибка при расшифровке: {e}")
        import traceback
        traceback.print_exc()