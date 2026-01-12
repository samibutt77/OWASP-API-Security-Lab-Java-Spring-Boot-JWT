package edu.nu.owaspapivulnlab.web;

import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;
import edu.nu.owaspapivulnlab.model.Account;
import edu.nu.owaspapivulnlab.model.AppUser;
import edu.nu.owaspapivulnlab.repo.AccountRepository;
import edu.nu.owaspapivulnlab.repo.AppUserRepository;

import java.util.*;

@RestController
@RequestMapping("/api/accounts")
public class AccountController {

    private final AccountRepository accounts;
    private final AppUserRepository users;

    public AccountController(AccountRepository accounts, AppUserRepository users) {
        this.accounts = accounts;
        this.users = users;
    }

    @GetMapping("/{id}/balance")
    public ResponseEntity<?> balance(@PathVariable Long id, Authentication auth) {
        AppUser me = users.findByUsername(auth.getName()).orElse(null);
        Account a = accounts.findById(id).orElse(null);
        if (a == null || me == null) return ResponseEntity.status(404).body(Map.of("error", "Account not found"));
        if (!a.getOwnerUserId().equals(me.getId()))
            return ResponseEntity.status(403).body(Map.of("error", "Access denied"));
        return ResponseEntity.ok(Map.of("balance", a.getBalance()));
    }

    @PostMapping("/{id}/transfer")
    public ResponseEntity<?> transfer(@PathVariable Long id, @RequestParam Double amount, Authentication auth) {
        if (amount == null || amount <= 0 || amount > 10000)
            return ResponseEntity.badRequest().body(Map.of("error", "Invalid amount"));

        AppUser me = users.findByUsername(auth.getName()).orElse(null);
        Account a = accounts.findById(id).orElse(null);
        if (a == null || me == null) return ResponseEntity.status(404).body(Map.of("error", "Account not found"));
        if (!a.getOwnerUserId().equals(me.getId()))
            return ResponseEntity.status(403).body(Map.of("error", "Access denied"));

        a.setBalance(a.getBalance() - amount);
        accounts.save(a);
        return ResponseEntity.ok(Map.of("status", "ok", "remaining", a.getBalance()));
    }

    @GetMapping("/mine")
    public ResponseEntity<?> mine(Authentication auth) {
        AppUser me = users.findByUsername(auth.getName()).orElse(null);
        if (me == null) return ResponseEntity.status(401).body(Map.of("error", "Unauthorized"));
        var list = accounts.findByOwnerUserId(me.getId());
        var safeList = list.stream().map(a -> Map.of("iban", a.getIban(), "balance", a.getBalance())).toList();
        return ResponseEntity.ok(safeList);
    }
}
