package murraco;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.springframework.boot.SpringApplication;

class SigningSecretTest {

  @Test
  void startup_outsideDevWithBlankSecret_fails() {
    assertStartupFails("", "missing or blank");
  }

  @Test
  void startup_outsideDevWithShortSecret_fails() {
    assertStartupFails("a".repeat(31), "is 31 bytes long");
  }

  private static void assertStartupFails(String secret, String expectedMessage) {
    Throwable cause = assertThrows(Throwable.class, () -> new SpringApplication(JwtAuthServiceApp.class)
        .run("--spring.profiles.active=prod", "--JWT_SECRET=" + secret, "--server.port=0"));
    while (cause.getCause() != null) {
      cause = cause.getCause();
    }
    assertTrue(cause.getMessage().contains(expectedMessage), cause.getMessage());
  }

}
