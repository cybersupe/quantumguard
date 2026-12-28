import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import javax.crypto.Cipher;

class Checkout {
    byte[] receiptId(byte[] order) throws Exception {
        return MessageDigest.getInstance("SHA-1").digest(order);
    }

    Cipher cardCipher() throws Exception {
        return Cipher.getInstance("AES/ECB/PKCS5Padding");
    }

    KeyPairGenerator deviceKeys() throws Exception {
        return KeyPairGenerator.getInstance("EC");
    }
}
