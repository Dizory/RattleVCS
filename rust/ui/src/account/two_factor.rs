// SPDX-License-Identifier: MIT
//! Authenticator enrollment, one-time backup codes and the second sign-in step.
use super::*;

// Pinned script shared only by the two one-time receipts.
const CLEAR: &str =
    r#"addEventListener("pagehide",()=>document.getElementById("one-time-content")?.remove());"#;
pub const CLEAR_CSP: &str = "sha256-m1sH3cAsEm0rl+BcLog20i00NorKiGxPHWUUWU5crVQ=";

pub struct Matrix {
    pub width: usize,
    pub modules: Vec<bool>,
}

fn qr_markup(code: &Matrix, label: &str) -> Option<String> {
    if !(21..=97).contains(&code.width) || code.modules.len() != code.width * code.width {
        return None;
    }
    let size = code.width + 8;
    let mut path = String::new();
    for (y, row) in code.modules.chunks_exact(code.width).enumerate() {
        let mut x = 0;
        while x < row.len() {
            if !row[x] {
                x += 1;
                continue;
            }
            let start = x;
            while x < row.len() && row[x] {
                x += 1
            }
            let width = x - start;
            let _ = write!(path, "M{} {}h{width}v1h-{width}z", start + 4, y + 4);
        }
    }
    Some(format!(
        r#"<svg class="enrollment-qr" role="img" aria-label="{}" viewBox="0 0 {size} {size}" shape-rendering="crispEdges">
      <rect width="{size}" height="{size}" fill="white"/><path fill="black" d="{path}"/></svg>"#,
        escape(label)
    ))
}

pub enum View<'a> {
    Off,
    Active(i64),
    Enroll {
        key: Option<&'a str>,
        qr: Option<Matrix>,
        request: &'a str,
    },
    Backup(&'a [String]),
}

pub fn settings(c: Chrome<'_>, view: View<'_>, ssh: bool) -> String {
    let l = c.locale;
    let t = |en, ru| language(l, en, ru);
    let title = t("Two-factor authentication", "Двухфакторная аутентификация");
    let token = csrf(c.session.csrf);
    let form = format!(
        r#"<form class="account-fields" action="/account/two-factor" method="post">{token}"#
    );
    let password = format!(
        r#"<label>{}<input type="password" name="password" autocomplete="current-password" maxlength="512" required></label>"#,
        t("Current password", "Текущий пароль")
    );
    let back = t("Back to security", "Вернуться к настройкам безопасности");
    let who = escape(c.session.actor.name);
    let nav = navigation(l, "security", ssh);
    let mut body = format!(
        r#"<section class="account-hub"><header class="page-heading"><h1>{title}</h1><p>@{who}</p></header>{nav}<section class="panel account-card factor">"#
    );
    match view {
        View::Off => {
            let _ = write!(body,r#"<h2>{}</h2><p>{}</p>{form}{password}<button class="btn btn-primary" name="action" value="begin">{}</button></form>"#,
                t("Set up an authenticator", "Подключить приложение"),
                t("After your password, Forge will ask for a six-digit code from your phone or computer. Have your authenticator app ready.",
                  "После ввода пароля Forge запросит шестизначный код с телефона или компьютера. Для настройки откройте приложение-аутентификатор."),
                t("Start setup", "Начать настройку"));
        }
        View::Active(count) => {
            let _ = write!(body,r#"<h2>{}</h2><p>{} <strong>{count}</strong></p><p>{}</p>{form}{password}<label>{}<input type="text" name="otp" spellcheck="false" autocapitalize="off" autocomplete="one-time-code" maxlength="48" required></label>
              <div class="factor-actions"><button class="btn" name="action" value="rotate">{}</button>
              <button class="btn btn-danger" name="action" value="disable">{}</button></div></form>"#,
                t("Protection is on", "Защита включена"),
                t("Unused backup codes", "Осталось резервных кодов"),
                t("Changing protection signs out your other sessions. New backup codes replace all previous codes.",
                  "При изменении защиты остальные сеансы завершатся. После выпуска нового набора старые резервные коды перестанут действовать."),
                t("Authenticator or backup code", "Код из приложения или резервный код"),
                t("Replace backup codes", "Заменить резервные коды"), t("Disable protection", "Отключить защиту"));
        }
        View::Enroll { key, request, qr } => {
            if let Some(key) = key {
                let _ = write!(
                    body,
                    r#"<div id="one-time-content"><h2>{}</h2>"#,
                    t(
                        "Add this account to your app",
                        "Добавьте аккаунт в приложение"
                    )
                );
                let key = format!(
                    r#"<code class="enrollment-key" dir="ltr">{}</code>"#,
                    escape(key)
                );
                if let Some(svg) = qr.as_ref().and_then(|code| {
                    qr_markup(
                        code,
                        t(
                            "Scan with your authenticator",
                            "Отсканируйте в приложении-аутентификаторе",
                        ),
                    )
                }) {
                    let _=write!(body,r#"<p>{}</p>{svg}<details class="manual-key"><summary>{}</summary>{key}</details>"#,
                        t("Scan this QR code with your authenticator app. Keep it private. This setup expires in ten minutes.",
                          "Отсканируйте QR-код в приложении-аутентификаторе. Никому его не показывайте. На настройку есть десять минут."),
                        t("Enter a key manually (TOTP)", "Ввести ключ вручную (TOTP)"));
                } else {
                    let _=write!(body,"<p>{}</p>{key}",
                        t("Choose a time-based code (TOTP). Enter the private key below manually. Keep it private. This setup expires in ten minutes.",
                          "Выберите код по времени (TOTP) и введите ключ вручную. Никому его не передавайте. На настройку есть десять минут."));
                }
                let _ = write!(body, "</div><script>{CLEAR}</script>");
            }
            let _ = write!(body,r#"<h2>{}</h2><p>{}</p>{form}{}<label>{}<input type="text" name="otp" autocomplete="one-time-code" inputmode="numeric" pattern="[0-9]{{6}}" maxlength="6" required></label>
              <button class="btn btn-primary" name="action" value="confirm">{}</button></form>"#,
                t("Confirm the code", "Подтвердите код"),
                t("Enter the code from your app to turn on protection and sign out other sessions.",
                  "Введите код из приложения. Защита включится, а остальные сеансы завершатся."),
                hidden("request",request), t("Six-digit code", "Шестизначный код"),
                t("Enable protection", "Включить защиту"));
        }
        View::Backup(codes) => {
            body.push_str(r#"<div id="one-time-content">"#);
            let _=write!(body,r#"<h2>{}</h2><p>{}</p><ul class="backup-codes" dir="ltr">"#,
                t("Save your backup codes", "Сохраните резервные коды"),
                t("Protection is on. These one-time codes appear only now. Keep them in a safe place outside Forge. If your device is unavailable, use one after entering your password.",
                "Защита включена. Коды видны только сейчас. Сохраните их в надёжном месте вне Forge. Если устройство недоступно, введите один из кодов после пароля. Каждый код действует один раз."));
            for code in codes {
                let _ = write!(body, "<li><code>{}</code></li>", escape(code));
            }
            let _ = write!(
                body,
                r#"</ul></div><script>{CLEAR}</script><a href="/account/security" class="btn btn-primary">{back}</a>"#
            );
        }
    }
    body.push_str("</section></section>");
    document(
        l,
        title,
        &shell_at(c, Active::Profile, None, &body, Some("/account/two-factor")),
    )
}

pub fn challenge(l: Locale, challenge: &str, retry: bool) -> String {
    let t = |en, ru| language(l, en, ru);
    let hint = t(
        "Enter a fresh code from your app or one of your saved backup codes.",
        "Введите новый код из приложения или один из сохранённых резервных кодов.",
    );
    let label = t("Verification code", "Код подтверждения");
    let back = t("Start again", "Вернуться ко входу");
    let proof = hidden("challenge", challenge);
    let fields = format!(
        r#"<p class="signin-hint">{hint}</p>{proof}
        <div class="signin-field"><label for="signin-code">{label}</label>
        <input id="signin-code" class="otp-login" type="text" name="otp" autofocus
           autocomplete="one-time-code" autocorrect="off" autocapitalize="off" spellcheck="false" maxlength="48" required></div>
        <a href="/login">{back}</a>"#
    );
    let message = retry.then_some(Notice {
        text: t(
            "This code is invalid or has already been used.",
            "Этот код неверен или уже использован.",
        ),
        russian_fallback: false,
    });
    login_form(l, message, &fields, false)
}
