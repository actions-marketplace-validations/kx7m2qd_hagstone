import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

public class Ciphers {
  void des() throws Exception {
    // ruleid: java-weak-cipher
    Cipher c = Cipher.getInstance("DES/CBC/PKCS5Padding");
  }

  void ecb() throws Exception {
    // ruleid: java-weak-cipher
    Cipher c = javax.crypto.Cipher.getInstance("AES/ECB/PKCS5Padding");
  }

  void bareAes() throws Exception {
    // ruleid: java-weak-cipher
    Cipher c = Cipher.getInstance("AES");
  }

  void rc4Key(byte[] k) {
    // ruleid: java-weak-cipher
    SecretKeySpec key = new SecretKeySpec(k, "RC4");
  }

  void gcm() throws Exception {
    // ok: java-weak-cipher
    Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
  }

  void rsa() throws Exception {
    // ok: java-weak-cipher
    Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
  }
}

class BackupEncryption {
    byte[] encrypt(byte[] keyBytes, byte[] iv, byte[] data) throws Exception {
        // ok: java-weak-cipher
        var cipher = Cipher.getInstance("AES/GCM/NoPadding");
        // ok: java-weak-cipher
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(keyBytes, "AES"), new GCMParameterSpec(128, iv));
        return cipher.doFinal(data);
    }

    byte[] legacy(byte[] keyBytes, byte[] data) throws Exception {
        // ruleid: java-weak-cipher
        var cipher = Cipher.getInstance("DESede/CBC/PKCS5Padding");
        // ruleid: java-weak-cipher
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(keyBytes, "DESede"));
        return cipher.doFinal(data);
    }
}
