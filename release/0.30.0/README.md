# RattleVCS 0.30.0-rc.1 — native Rust preview

**Experimental prerelease.** The server and daily release checker are native Linux Rust executables, with system libraries. The deployed images do not require Python, Rattle, QEMU or the Git CLI; stock Git is an independent test client.

## Evidence and scope

The materialized native source is in the repository’s `rust/` subdirectory of this release snapshot. The root-level historical implementation is retained for compatibility/history, and is not the native candidate. Use the verified native Docker archives below rather than assuming a historical Dockerfile is the accepted production package.

The exact full source manifest SHA-256 is `1f0705ad8a6016eb12cc63d848eaac6d2ca2b96d5609f1e4a695ec2da602780c`.

- [Native full-profile and rebind tests](https://github.com/Dizory/RattleVCS/actions/runs/51526464410), head `97199e9`: PASS on native Linux amd64 and arm64. Includes default supervisor PID1, stock Git push (including ordinary new branch and objects in one step), clone and strict fsck, scoped MCP, PR, LFS, browser login, rejection cases, verified shutdown and witnessed new-namespace rebind, and separate release checker.
- [Fresh isolated bootstrap](https://github.com/Dizory/RattleVCS/actions/runs/51527775898), head `7c9ca131`: PASS on native Linux amd64 and arm64, using the supplied host bootstrap script.

These are isolated synthetic tests, not evidence of full production operation on a phone. The accepted full profile uses one anchor repository and bounded operations, with fresh independent stores and narrowly scoped grants. It is not a guarantee of unrestricted multi-repository or large-object workloads, real external agent/provider execution, automatic restart, migration of arbitrary existing 0.29 data, or actual Dokploy/Redmi deployment. No existing instance is updated by this release.

## Obtain and verify the images

Choose **one architecture**: `amd64` for x86-64 or `arm64` for AArch64. Release assets use the following exact naming scheme (replace ARCH with amd64 or arm64):

- `RattleVCS-server-0.30.0-linux-ARCH.docker.tar.gz`
- `RattleVCS-release-check-0.30.0-linux-ARCH.docker.tar.gz`
- For each archive stem, the matching `.notices.tar.gz` and `.SHA256SUMS`.

For each stem, download the three matching files from this release. In their directory, verify the release checksums with `sha256sum -c STEM.SHA256SUMS`. Extract the notices archive into its own empty directory; inspect `IMAGE.txt` and `ARCHIVE-VERIFIED.json` (PASS, expected architecture, matching image ID, config/layer verification). From inside that directory, verify `sha256sum -c SHA256SUMS --ignore-missing` and ensure only the Docker archive is absent there; check that `notices/NATIVE-RUNTIME-FILES.sha256` hashes to the runtime-manifest value in IMAGE.txt. The server notices/SOURCE-FILES.sha256 and checker notices/UNIFIED-SOURCE-FILES.sha256 must hash to the source manifest above. Checksums are integrity receipts, not an independent publisher signature.

Load the verified archive using `docker load -i ARCHIVE.docker.tar.gz`; compare the loaded image ID and architecture via `docker image inspect` against IMAGE.txt. Use the exact `sha256:...` image ID, never a floating tag. The checker is optional and separate.

## First launch: fresh isolated instance only

Use the exact `bootstrap-fresh-isolated-r3.sh` next to this README in `release/0.30.0/` (script SHA-256 `72a2fa5f68bddbb1eb3d4483d697c01ed357d4c857aa9da9107d2fa52a503fd6`). It is a host-operator tool, **not an installer for existing data**. Requirements: GNU/Linux, rootful local Docker, Bash, jq and ordinary GNU utilities; a root-owned, non-symlink, not group/world-writable `/var/lib/rattlevcs` (and safe parents). Choose a never-used instance name. From a trusted local terminal:

```sh
sudo bash bootstrap-fresh-isolated-r3.sh \
  IMAGE_ID RUNTIME_MANIFEST_SHA256 NEW_INSTANCE OWNER SLUG AUTHORITY
```

- IMAGE_ID is the exact server image ID including `sha256:`; RUNTIME_MANIFEST_SHA256 is the 64-hex digest in that server receipt, not the source or archive digest.
- NEW_INSTANCE is a new lower-case instance name; OWNER is the initial owner login; SLUG is its anchor repository. AUTHORITY is a canonical lower-case DNS name, without scheme or port, and must not use a reserved test suffix.
- Enter the new password at the protected stdin prompt; not in arguments, environment, Compose or logs.
- The script refuses existing instance paths, creates fresh independent data/trust stores, binds actual namespace and mount identities, keeps trust mounts read-only in the final container and installs role-specific records through detached offline jobs. It admits the fixed Full V2 launch only after checking the actual manifests and grants. Success prints the new path and container ID.
- **No external network or published ports.** The isolated service is intentionally not an Internet-accessible site. The profile uses UID/GID 65532, read-only image root, no capabilities, no-new-privileges, no automatic restart. On refusal, inspect the new instance; no existing data is removed.

Production ingress requires a separately witnessed canonical HTTPS:443 reverse proxy and exact private edge peer; no direct published internal port or user-supplied edge credential. Do not copy launch permits across namespaces or turn on automatic restart. Rebind is tested with newly witnessed mounts, boot/namespace identity and explicit fresh grants; the isolated bootstrap does not automate safe real-host rebind or production ingress. The separate `compose.full-v2-draft-r2.yaml` in this directory is an operator reference, not a turnkey deployment.

Do not stop or change an existing live 0.29 instance merely to run this prerelease. A future separately authorized migration test must use a consistent independent cold snapshot with the selected source preserved read-only. Only a narrowly bounded cold ordinary single-anchor snapshot with an empty original LFS store qualifies for the experimental native admission path, on independent copies; do not point bootstrap at it or swap real volumes/domains. Actual upgrades and rollback remain separate operator acceptance work.

## Daily release checker

The optional matching `release-check` image reads stable GitHub release metadata over HTTPS from the fixed project endpoint once per day; no token, telemetry, repository or user-data mounts, published port, automatic download or installation. Its status directory `/run/rattlevcs-release-check` is writable only by the dedicated checker and read-only in the server. An authorized Settings page can show the installed version, latest stable version/link and check time. Prereleases are not offered as stable updates; network failures leave the system unchanged. The documented native runtime version is 0.30.0, while the distribution release tag is v0.30.0-rc.1.

## License

Project source: MIT. Each image includes component license/copyright notices, the system package list and exact source/runtime manifests. Retain the matching notices archive on redistribution; system libraries are governed by their own licenses.

---

# Кратко по-русски

**0.30.0-rc.1 — предварительный релиз, не готовое обновление рабочей системы.** Сервер и отдельная проверка релизов исполнены нативно на Rust, без Python/Rattle/QEMU/Git CLI в рабочих образах. На amd64 и arm64 в CI пройдены реальный Git, MCP, PR, LFS, вход владельца, проверяемая остановка и повторная привязка нового пространства имён, а также запуск новой изолированной системы одной командой. Ссылки на тесты и точный SHA исходников приведены выше. Нативный код находится в каталоге `rust/` снимка релиза; код прежней версии в корне сохранён для истории. Используйте именно проверенные архивы.

Скачайте архивы для своей архитектуры, соответствующие notices и SHA256SUMS; проверьте контрольные суммы, IMAGE.txt, ARCHIVE-VERIFIED.json, манифесты, загрузите через docker load, сверьте ID образа. Для **новой** изолированной установки используйте показанную команду bootstrap-fresh-isolated-r3.sh: точные ID и SHA манифеста server, новое имя, логин, имя репозитория и канонический DNS без порта. Пароль вводится локально в stdin. Скрипт отказывается работать с существующим каталогом, не публикует порты и не подключает внешний интернет.

Подключение настоящего HTTPS-прокси и переход на новую namespace-привязку требуют отдельных проверенных разрешений; не переносите разрешения между контейнерами и не включайте автоматический рестарт сервера. Поддержка произвольной миграции .29, большой нагрузки/нескольких репозиториев и внешних ИИ-провайдеров, реального Dokploy и физического Redmi не доказана. Старую систему не заменять. Проверка stable-релизов раз в сутки выполняется отдельным образом, только читает метаданные GitHub, не скачивает и не устанавливает обновления. MIT и лицензии зависимостей включены в notices.
