import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Profile;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.WebSecurityCustomizer;
import org.springframework.security.web.SecurityFilterChain;

public class Security {
  @Bean
  SecurityFilterChain chain(HttpSecurity http) throws Exception {
    http.authorizeHttpRequests(a -> {
      // ruleid: java-admin-route-without-auth
      a.requestMatchers("/admin/**").permitAll();
      // ruleid: java-admin-route-without-auth
      a.requestMatchers("/actuator/**").permitAll();
      // ok: java-admin-route-without-auth
      a.requestMatchers("/actuator/health", "/actuator/info").permitAll();
      // ok: java-admin-route-without-auth
      a.requestMatchers("/public/**", "/login").permitAll();
      a.anyRequest().authenticated();
    });
    return http.build();
  }

  @Bean
  SecurityFilterChain legacy(HttpSecurity http) throws Exception {
    // ruleid: java-admin-route-without-auth
    http.authorizeRequests().anyRequest().permitAll();
    return http.build();
  }

  @Bean
  SecurityFilterChain jhipster(HttpSecurity http, Environment env) throws Exception {
    http.authorizeHttpRequests(authz ->
      authz
        // ok: java-admin-route-without-auth
        .requestMatchers("/management/health").permitAll()
        // ok: java-admin-route-without-auth
        .requestMatchers("/management/info", "/management/prometheus").permitAll()
        .requestMatchers("/management/**").hasAuthority("ROLE_ADMIN")
    );
    if (env.acceptsProfiles(Profiles.of("dev"))) {
      // ok: java-admin-route-without-auth
      http.authorizeHttpRequests(authz -> authz.requestMatchers("/h2-console/**").permitAll());
    }
    return http.build();
  }

  @Bean
  @Profile("dev")
  SecurityFilterChain devOnly(HttpSecurity http) throws Exception {
    // ok: java-admin-route-without-auth
    http.authorizeHttpRequests(a -> a.requestMatchers("/h2-console/**").permitAll());
    return http.build();
  }

  @Bean
  SecurityFilterChain console(HttpSecurity http) throws Exception {
    // ruleid: java-admin-route-without-auth
    http.authorizeHttpRequests(a -> a.requestMatchers("/h2-console/**").permitAll());
    return http.build();
  }

  @Bean
  WebSecurityCustomizer ignore() {
    // ruleid: java-admin-route-without-auth
    return web -> web.ignoring().requestMatchers("/management/**");
  }
}
