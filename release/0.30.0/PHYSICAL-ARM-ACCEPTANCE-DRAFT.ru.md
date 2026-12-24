# Проверка на физическом ARM64 перед установкой (черновик, не разрешение на запуск)

Цель: подтвердить тот же **проверенный CI образ Full V2** на реальном ARM64
сервере, не затрагивая существующий экземпляр .29, Gitea, Dokploy domains,
рабочие тома, учетные записи или DNS. Только после отдельного согласия на
изолированный стенд. Не подменять отсутствие результата результатом CI.

## До запуска

1. Установить фактическую архитектуру, версию ядра, тип Docker (rootful /
   rootless) и свободное место через read-only системную диагностику.
   Не предполагать версию Android-ядра. Не менять sysctl, capabilities,
   AppArmor, сеть или настройки действующих контейнеров.
2. Проверить точный SHA-256 ранее принятого native ARM64 Docker-архива,
   SOURCE-FILES и NATIVE-RUNTIME-FILES, образ после docker load, архитектуру
   linux/arm64, UID65532, ENTRYPOINT rv-owner-supervisor и CMD
   --operator-launch-full-v2. Никакого QEMU, скачивания произвольных образов,
   токенов, реальных паролей или иной платформы вместо ARM64.
3. Только новый временный изолированный инвентарь: source/active/control/
   journal, отдельно original/copy/enrollment LFS, четыре независимых
   RO trust, private disk spool и root-owned operator config. Не использовать
   имена/тома действующих сервисов. Фиксировать исходную доступность и свободное
   место; при нехватке остановить тест, не чистить чужие данные.
4. Для TLS/HTTP - новая внутренняя сеть без published ports и без egress,
   точные private server/proxy IP, отдельный локальный CA для
   git.example.org, только stock test clients в той же сети. Не подключать
   сервис к Dokploy shared proxy на этом этапе. Если на хосте нет нужного
   диагностического инструмента, отдельно согласовать минимальный test client;
   не устанавливать лишнее ПО без разрешения.

## Реальный проход

- native fresh init, native copy-fresh, pair, copy-fresh-lfs и LFS binding;
- полный V2 как реальный OCI PID1, все trust mount строго RO от создания:
  native nonsecret emit из текущего namespace, отдельный create-exclusive
  detached installer, root plan+permit только при совпадении mount IDs/dev:ino.
  Runtime не требует mount_setattr, privileged контейнера или shell;
- stock Git ls-remote/clone/fsck, push и read-PAT denial, browser login,
  official MCP read/write/scoped PR, stock Git LFS с exact SHA и independent
  cache; только synthetic credentials, нигде не логировать ключи;
- отдельный daily sidecar native ARM, exact version/status/TLS fail-closed,
  без томов Forge и автоматической установки. Для local test нет external
  GitHub fetch; реальный egress только после разрешения;
- мониторить elapsed time, docker stats --no-stream, cgroup memory.peak
  (если доступно), размер docker image/данных, idle/transfer latency и
  работающий старый экземпляр. Оговорить отсутствующие счетчики, не
  переносить x86 CI показатели на телефон.

## Завершение

Остановить новый ingress и выполнить настоящий Docker SIGTERM с выдержкой
до 240s, проверить authenticated VERIFIED STOP, exit0, no pending receipt/
staging, неизменный immutable source и exact Git/DB/LFS readback. При
неопределенности оставить тестовые данные для расследования, не повторять
и не откатывать автоматически. Удалять только созданные нами изолированные
ресурсы после фиксации результата и проверки их идентичности.

Новая namespace/переустановка со старым permit обязана отказать до listen.
Реальный переход на новые RO trust для сохранённых данных допускается только
отдельным подтверждённым операторским rebind (проверяемый handback и stopped
state digest). Никакого автоматического запуска после неопределённого stop.

## Установка на существующую .29

Не входит в этот тест. Сначала остановленная независимая копия/backup;
только явный native cold-ordinary permit при поддерживаемом малом
single-anchor формате и пустом LFS, иначе отказ без изменений. Не
применять этот механизм к неизвестному multi/Large/непустому LFS и не
обещать старый rollback без потери записей после cutover.

Даже PASS на физическом синтетическом стенде не разрешает автоматически
переключить действующий домен или том. После отдельного решения пользователя
использовать проверенный native release и отдельный updater sidecar
(HTTPS metadata только, без скачивания/установки автоматически).
