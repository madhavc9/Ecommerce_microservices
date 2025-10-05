package com.example.demo.config;

import com.example.demo.Security.JwtAuthenticationFilter;
import com.example.demo.service.CustomUserDetailsService;
import com.example.demo.repository.UserRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

@Configuration
public class SecurityConfig {

    @Value("${spring.profiles.active:dev}")
    private String activeProfile;

    private final CustomUserDetailsService userDetailsService;
    private final JwtAuthenticationFilter jwtFilter;

    public SecurityConfig(CustomUserDetailsService userDetailsService, JwtAuthenticationFilter jwtFilter) {
        this.userDetailsService = userDetailsService;
        this.jwtFilter = jwtFilter;
    }

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
            .csrf(csrf -> csrf.disable())
            .cors(cors -> {}) // default CORS
            .authorizeHttpRequests(auth -> {
                auth.requestMatchers("/auth/**", "/actuator/**").permitAll();

                // H2 Console (only for dev)
                if ("dev".equalsIgnoreCase(activeProfile)) {
                    auth.requestMatchers("/h2-console/**").permitAll();
                }

                // Product Service
                auth.requestMatchers(HttpMethod.GET, "/productservice/**").hasAnyRole("USER", "ADMIN");
                auth.requestMatchers(HttpMethod.POST, "/productservice/**").hasRole("ADMIN");
                auth.requestMatchers(HttpMethod.PUT, "/productservice/**").hasRole("ADMIN");
                auth.requestMatchers(HttpMethod.DELETE, "/productservice/**").hasRole("ADMIN");

                // Order Service
                auth.requestMatchers("/orderservice/**").hasAnyRole("USER", "ADMIN");

                // Customer Service
                auth.requestMatchers(HttpMethod.GET, "/customerservice/**").hasAnyRole("USER", "ADMIN");
                auth.requestMatchers(HttpMethod.POST, "/customerservice/**").hasAnyRole("USER", "ADMIN");
                auth.requestMatchers(HttpMethod.PUT, "/customerservice/**").hasRole("ADMIN");
                auth.requestMatchers(HttpMethod.DELETE, "/customerservice/**").hasRole("ADMIN");

                // everything else requires authentication
                auth.anyRequest().authenticated();
            })
            .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS));

        // Add JWT authentication filter before UsernamePasswordAuthenticationFilter
        http.addFilterBefore(jwtFilter, UsernamePasswordAuthenticationFilter.class);

        // Allow H2 console frames in dev
        if ("dev".equalsIgnoreCase(activeProfile)) {
            http.headers(headers -> headers.frameOptions().disable());
        }

        return http.build();
    }

    @Bean
    public AuthenticationManager authenticationManager(AuthenticationConfiguration configuration) throws Exception {
        return configuration.getAuthenticationManager();
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }
}