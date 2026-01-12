/*
 * 3. Resource Ownership Enforcement
 */

package edu.nu.owaspapivulnlab.web;

import edu.nu.owaspapivulnlab.model.AppUser;
import edu.nu.owaspapivulnlab.repo.AppUserRepository;
import jakarta.validation.Valid;
import jakarta.validation.constraints.*;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.security.Principal;
import java.util.*;
import java.util.stream.Collectors;

/**
 * Secure UserController (Self-contained version)
 * ----------------------------------------------
 * Fixes applied:
 * - API1 (BOLA): Ownership check
 * - API3 (Data Exposure): Hide sensitive fields
 * - API5 (Broken Function Auth): Restrict delete/list to ADMIN
 * - API6 (Mass Assignment): Disallow setting role/isAdmin
 * - API8/API9 (Input Validation): Sanitize query params
 */
@RestController
@RequestMapping("/api/users")
public class UserController {

    private final AppUserRepository users;

    public UserController(AppUserRepository users) {
        this.users = users;
    }

    /*
     * 4. Data Exposure Control
     */
    private Map<String, Object> safeUser(AppUser user) {
        Map<String, Object> map = new HashMap<>();
        map.put("id", user.getId());
        map.put("username", user.getUsername());
        map.put("email", user.getEmail());
        // intentionally NOT returning password, role, isAdmin
        return map;
    }

    /*
     * 6. Mass Assignment Prevention + 9. Input Validation
     */
    public static class CreateUserDTO {
        @NotBlank(message = "Username cannot be blank")
        @Size(min = 3, max = 25, message = "Username must be between 3–25 characters")
        @Pattern(regexp = "^[a-zA-Z0-9_]+$", message = "Username can only contain letters, numbers, and underscores")
        private String username;

        @NotBlank(message = "Password cannot be blank")
        @Size(min = 8, max = 64, message = "Password must be between 8–64 characters")
        private String password;

        @Email(message = "Invalid email format")
        @Size(max = 100, message = "Email cannot exceed 100 characters")
        private String email;

        // getters/setters
        public String getUsername() {
            return username;
        }

        public void setUsername(String username) {
            this.username = username;
        }

        public String getPassword() {
            return password;
        }

        public void setPassword(String password) {
            this.password = password;
        }

        public String getEmail() {
            return email;
        }

        public void setEmail(String email) {
            this.email = email;
        }
    }

    @PostMapping
    public ResponseEntity<?> create(@Valid @RequestBody CreateUserDTO dto) {
        if (users.findByUsername(dto.getUsername()).isPresent()) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of("error", "Username already exists"));
        }

        AppUser user = new AppUser();
        user.setUsername(dto.getUsername());
        user.setPassword(dto.getPassword());
        user.setEmail(dto.getEmail());
        user.setRole("USER");
        user.setAdmin(false);
        users.save(user);

        return ResponseEntity.status(HttpStatus.CREATED).body(safeUser(user));
    }

    /*
     * 3. Resource Ownership Enforcement
     * FIXED (API1: BOLA) — Only owner can access their own user data.
     */
    @GetMapping("/{id}")
    public ResponseEntity<?> get(
            @PathVariable @Positive(message = "User ID must be positive") @Max(value = 1000000, message = "User ID too large") Long id,
            Principal principal) {

        Optional<AppUser> opt = users.findById(id);
        if (opt.isEmpty()) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("error", "User not found"));
        }

        AppUser user = opt.get();

        if (principal == null || !user.getUsername().equalsIgnoreCase(principal.getName())) {
            throw new AccessDeniedException("Access denied — cannot view another user's data.");
        }

        return ResponseEntity.ok(safeUser(user));
    }

    /*
     * FIXED (API9 + API3): Input validation and safe return
     */
    @GetMapping("/search")
    public ResponseEntity<?> search(
            @RequestParam @NotBlank(message = "Query cannot be blank") @Size(min = 2, max = 50, message = "Query length must be between 2–50 characters") String q) {

        List<AppUser> found = users.search(q);
        List<Map<String, Object>> results = found.stream()
                .map(this::safeUser)
                .collect(Collectors.toList());

        return ResponseEntity.ok(results);
    }

    /**
     * FIXED (API3: Data Exposure) — Return only safe user data
     * FIXED (API5: Function-level Auth) — Only admins can list all users
     */
    @GetMapping
    public ResponseEntity<?> list(Authentication auth) {
        if (auth == null || auth.getAuthorities().stream().noneMatch(a -> a.getAuthority().equals("ROLE_ADMIN"))) {
            throw new AccessDeniedException("Only admins can list users");
        }

        List<Map<String, Object>> result = users.findAll().stream()
                .map(this::safeUser)
                .collect(Collectors.toList());

        return ResponseEntity.ok(result);
    }

    /**
     * FIXED (API5): Only admin can delete users.
     */
    @DeleteMapping("/{id}")
    public ResponseEntity<?> delete(
            @PathVariable @Positive(message = "User ID must be positive") @Max(value = 1000000, message = "User ID too large") Long id,
            Authentication auth) {

        boolean isAdmin = auth != null && auth.getAuthorities().stream()
                .anyMatch(a -> a.getAuthority().equals("ROLE_ADMIN"));

        if (!isAdmin) {
            throw new AccessDeniedException("Only admin can delete users");
        }

        if (!users.existsById(id)) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("error", "User not found"));
        }

        users.deleteById(id);
        return ResponseEntity.ok(Map.of("status", "deleted"));
    }
}
