# Участие в разработке · Contributing

[English](#english)

Для исправления опишите наблюдаемое поведение и минимальный пример на вымышленных данных. Для новой функции укажите, как она ведёт себя при отказе DNS, сети и резервного пути. Включите регрессионный тест. Изменения интерфейса и поведения отражайте в обеих версиях README.

Не включайте конфигурацию домашней сети, историю доменов, ссылки подписок, адреса пользователей, токены и дампы трафика. Перед публикацией проверьте автора коммита и адрес электронной почты. Для сообщений об уязвимостях см. [SECURITY.md](SECURITY.md).

## Проверка · Checks

```sh
go vet ./...
go test -race -count=1 ./...
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=false -o /tmp/lotsman-arm64 ./cmd/lotsman
cd openwrt
node tests/controller.cjs
node tests/refresh.cjs
sh tests/adapter.sh
```

Интеграционные тесты TPROXY запускайте в изолированном сетевом пространстве Linux. Подойдёт отдельная виртуальная машина или само устройство с поддержкой сетевых пространств имён, nftables и TPROXY. Для повседневной работы Лоцмана отдельный тестовый компьютер не требуется. См. [сценарий испытаний](docs/controller.md). Не меняйте рабочие правила для запуска тестов.

## English

Use a focused change and include a regression test with synthetic data. Document the failure mode, expected behaviour and recovery when DNS, the WAN or the backup path fails. Update both READMEs when changing visible behaviour. Run the checks above. Privileged Linux namespace tests are opt-in.

Keep real device details, addresses, tokens, subscriptions, packet captures and full logs out of commits and issues. Check your Git author email before pushing. See [SECURITY.md](SECURITY.md) for private reporting.
