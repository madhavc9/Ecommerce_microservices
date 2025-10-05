package com.example.demo.model;

import jakarta.persistence.*;

/**
 * Entity class for storing user credentials and roles.
 * Compatible with AuthController and CustomUserDetailsService.
 */
@Entity
@Table(name = "users")
public class AppUser {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(unique = true, nullable = false)
    private String username;

    @Column(nullable = false)
    private String password;

    @Column(nullable = false)
    private boolean enabled = true;

    /**
     * Single role for simplicity: e.g., ROLE_USER, ROLE_ADMIN
     */
    @Column(nullable = false)
    private String role;

    // ✅ Constructors
    public AppUser() {
    }

    public AppUser(Long id, String username, String password, boolean enabled, String role) {
        this.id = id;
        this.username = username;
        this.password = password;
        this.enabled = enabled;
        this.role = role;
    }

    // ✅ Getters and Setters
    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }

    public String getUsername() { return username; }
    public void setUsername(String username) { this.username = username; }

    public String getPassword() { return password; }
    public void setPassword(String password) { this.password = password; }

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }

    public String getRole() { return role; }
    public void setRole(String role) { this.role = role; }

    // ✅ Static builder method (manual, like Lombok's builder)
    public static AppUserBuilder builder() {
        return new AppUserBuilder();
    }

    public static class AppUserBuilder {
        private Long id;
        private String username;
        private String password;
        private boolean enabled = true;
        private String role;

        public AppUserBuilder id(Long id) { this.id = id; return this; }
        public AppUserBuilder username(String username) { this.username = username; return this; }
        public AppUserBuilder password(String password) { this.password = password; return this; }
        public AppUserBuilder enabled(boolean enabled) { this.enabled = enabled; return this; }
        public AppUserBuilder role(String role) { this.role = role; return this; }

        public AppUser build() {
            return new AppUser(id, username, password, enabled, role);
        }
    }
}