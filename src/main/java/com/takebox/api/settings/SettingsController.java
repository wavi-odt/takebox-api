package com.takebox.api.settings;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** GET /api/v1/settings/public — o que o frontend precisa de saber antes de tudo (aviso, registos, manutenção). */
@RestController
@RequestMapping("/api/v1/settings")
public class SettingsController {

    private final SettingsService settings;

    public SettingsController(SettingsService settings) {
        this.settings = settings;
    }

    @GetMapping("/public")
    public AppSettings publicSettings() {
        return settings.get();
    }
}
