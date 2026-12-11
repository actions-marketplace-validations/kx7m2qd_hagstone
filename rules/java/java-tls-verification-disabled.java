import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLSession;
import javax.net.ssl.X509TrustManager;

class TrustAll implements X509TrustManager {
  @Override
  public void checkClientTrusted(final X509Certificate[] chain, final String auth) throws CertificateException {}

  @Override
  // ruleid: java-tls-verification-disabled
  public void checkServerTrusted(final X509Certificate[] chain, final String auth) throws CertificateException {}

  public X509Certificate[] getAcceptedIssuers() {
    return new X509Certificate[0];
  }
}

class Delegating implements X509TrustManager {
  private X509TrustManager inner;

  // ok: java-tls-verification-disabled
  public void checkServerTrusted(X509Certificate[] chain, String auth) throws CertificateException {
    inner.checkServerTrusted(chain, auth);
  }
}

class AnyHost implements HostnameVerifier {
  @Override
  // ruleid: java-tls-verification-disabled
  public boolean verify(final String hostname, final SSLSession session) {
    return true;
  }
}

class OneHost implements HostnameVerifier {
  // ok: java-tls-verification-disabled
  public boolean verify(String hostname, SSLSession session) {
    return "api.example.com".equals(hostname);
  }
}

class Client {
  void configure(HttpsURLConnection c) {
    // ruleid: java-tls-verification-disabled
    c.setHostnameVerifier((h, s) -> true);
    // ruleid: java-tls-verification-disabled
    Object v = NoopHostnameVerifier.INSTANCE;
    // ok: java-tls-verification-disabled
    c.setHostnameVerifier(HttpsURLConnection.getDefaultHostnameVerifier());
  }
}
