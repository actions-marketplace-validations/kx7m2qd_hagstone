import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwt;
import io.jsonwebtoken.JwtParser;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.Jwts;

class JWTRefreshEndpoint {
  private static final String JWT_PASSWORD = System.getenv("JWT_PASSWORD");

  Object refresh(String token) {
    // ruleid: java-jwt-unsigned-accepted
    Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(token.replace("Bearer ", ""));
    return jwt.getBody();
  }

  Object builder(String token, java.security.Key key) {
    JwtParser parser = Jwts.parserBuilder().setSigningKey(key).build();
    // ruleid: java-jwt-unsigned-accepted
    return parser.parse(token).getBody();
  }

  // --- safe ---

  Claims checked(String token) {
    // ok: java-jwt-unsigned-accepted
    Jws<Claims> jws = Jwts.parser().setSigningKey(JWT_PASSWORD).parseClaimsJws(token);
    return jws.getBody();
  }

  Claims checkedBuilder(String token, java.security.Key key) {
    // ok: java-jwt-unsigned-accepted
    return Jwts.parserBuilder().setSigningKey(key).build().parseClaimsJws(token).getBody();
  }
}
