package murraco;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;
import org.springframework.test.web.servlet.MockMvc;

import murraco.repository.UserRepository;

@SpringBootTest(properties = {"spring.profiles.active=prod", "JWT_SECRET=a-test-secret-for-the-prod-profile"})
@AutoConfigureMockMvc
class NonDevProfileTest {

  @Autowired
  private ApplicationContext context;

  @Autowired
  private UserRepository userRepository;

  @Autowired
  private MockMvc mockMvc;

  @Test
  void demoUsers_areNotCreated() {
    assertEquals(0, userRepository.count());
  }

  @Test
  void h2Console_isNotRegisteredNorOpen() throws Exception {
    assertFalse(context.containsBean("h2Console"));

    mockMvc.perform(get("/h2-console/"))
        .andExpect(status().isForbidden())
        .andExpect(header().string("X-Frame-Options", "DENY"));
  }

}
