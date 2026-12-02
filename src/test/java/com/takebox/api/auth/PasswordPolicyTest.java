package com.takebox.api.auth;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.takebox.api.auth.service.PasswordPolicy;
import com.takebox.api.common.error.ApiException;
import org.junit.jupiter.api.Test;

/** Testes rápidos, sem Docker. */
class PasswordPolicyTest {

    private final PasswordPolicy policy = new PasswordPolicy();

    @Test
    void acceptsLongPassphrases() {
        assertThatCode(() -> policy.check("noite na praia 27", "mara@mail.com")).doesNotThrowAnyException();
    }

    @Test
    void rejectsShortCommonRepeatedOrEmailPasswords() {
        for (String pw : new String[] {"1234567", "password", "aaaaaaaaaa", "ababababab", "mara@mail.com"}) {
            assertThatThrownBy(() -> policy.check(pw, "mara@mail.com")).isInstanceOf(ApiException.class);
        }
        // a parte antes do @ também não serve
        assertThatThrownBy(() -> policy.check("MARALOPES", "maralopes@mail.com")).isInstanceOf(ApiException.class);
    }

    @Test
    void rejectsHugePasswords() {
        assertThatThrownBy(() -> policy.check("a1b2c3".repeat(30), null)).isInstanceOf(ApiException.class);
    }
}
