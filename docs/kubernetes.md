# OpenWitness в Kubernetes

Чарт запускает HTTP API принятия решений `openwitness serve` на Linux. Клиент передаёт имя и digest выпуска вместе с подписанным свидетельством. Сервис сверяет доказательства с каталогом оператора. Применение решения и запуск проверенного артефакта остаются обязанностью вызывающего CI или шлюза. [Контракт API](platform.md#допуск-через-http)

## Установка

Понадобятся Helm, `kubectl`, namespace в целевом кластере, проверенный digest образа сервиса и каталог допуска. Чарт использует Linux-узлы и сеть Pod с IPv4. Сетевые правила требуют CNI с поддержкой Kubernetes NetworkPolicy. Проверьте, что другие политики для этих Pod не расширяют доступ. [Kubernetes NetworkPolicy](https://kubernetes.io/docs/concepts/services-networking/network-policies/)

Подготовьте каталог из следующих файлов. Пример использует политику и требования для одного сценария. Для набора сценариев положите `suite.json` и все файлы, на которые он ссылается.

| Файл | Содержимое |
| --- | --- |
| `catalog.json` | Имена субъектов и пути к файлам допуска относительно каталога |
| `contract.json` | Контракт ожидаемых эффектов инструмента |
| `policy.json` | Доверенные издатели с публичными ключами и политика допуска |
| `requirements.json` | Ожидаемые отпечатки сценария и конфигурации |

Храните в ConfigMap только данные, доступные операторам namespace. Приватные ключи подписанта и захваты наблюдателя принадлежат контуру выпуска. Монтирование каталога рассчитано на плоский набор файлов. Используйте относительные имена файлов в каталоге и наборе сценариев.

Из каталога OpenWitness выполните следующие команды с выбранным kube-context. Замените `catalog_dir` и `image_ref` утверждёнными значениями. При установке из выпуска возьмите ссылку на образ из проверенного файла `openwitness-gate-image.txt`, а `chart` задайте путём к проверенному архиву Helm-чарта. [Проверка артефактов выпуска](install.md)

```bash
context='your-approved-context'
namespace='openwitness'
catalog_dir='/absolute/path/to/approved-catalog'
catalog_name='openwitness-catalog-v1'
image_ref='ghcr.io/OWNER/REPOSITORY/openwitness-gate@sha256:<approved-digest>'
chart='deploy/helm/openwitness'
catalog_sha="$(openwitness catalog-fingerprint --catalog "$catalog_dir/catalog.json")"

kubectl --context "$context" -n "$namespace" create configmap "$catalog_name" \
  --from-file="$catalog_dir" --dry-run=client -o json \
  | python3 -c 'import json, sys; obj = json.load(sys.stdin); obj["immutable"] = True; json.dump(obj, sys.stdout)' \
  | kubectl --context "$context" -n "$namespace" create -f -

helm --kube-context "$context" --namespace "$namespace" upgrade --install gate "$chart" \
  --set-string "image.reference=$image_ref" \
  --set-string "catalog.configMapName=$catalog_name" \
  --set-string "catalog.expectedSha256=$catalog_sha" --wait --timeout 2m
```

Чарт создаёт Deployment, Service типа ClusterIP и NetworkPolicy. Контейнер работает без токена ServiceAccount, с непривилегированным UID, seccomp и файловой системой только для чтения. Каталог монтируется только для чтения. Чарт ограничивает доступ на входе и выходе. Kubelet продолжает выполнять проверки `/healthz` и `/readyz`.

## Доступ к API

Для ручной проверки пробросьте сервис на loopback. Права на проброс задаёт RBAC кластера. Держите этот процесс в отдельном терминале.

```bash
kubectl --context "$context" -n "$namespace" port-forward --address 127.0.0.1 \
  service/ow-gate 8089:8089
```

```bash
curl -fsS -i http://127.0.0.1:8089/readyz
```

Готовый сервис возвращает HTTP 204 и заголовок `X-OpenWitness-Catalog-Sha256`. Передавайте независимо утверждённый отпечаток в запросе допуска для привязки решения к ревизии. [Kubernetes port-forward](https://kubernetes.io/docs/tasks/access-application-cluster/port-forward-access-application-cluster/)

Чтобы допустить конкретный Pod клиента, добавьте положительные селекторы в отдельный файл значений чарта. Для клиента в другом namespace укажите оба селектора в одном элементе. Если namespace выбран по имени, значение `kubernetes.io/metadata.name` соответствует его имени.

```yaml
networkPolicy:
  ingressFrom:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: approved-integrations
      podSelector:
        matchLabels:
          app.kubernetes.io/name: approved-gateway
```

Ограничьте право выставлять разрешённые метки командами, управляющими клиентами. HTTP-сервис полагается на границу доступа оператора. Для автоматических удалённых запросов применяйте доверенный TLS-прокси с аутентификацией и разрешайте в NetworkPolicy только его Pod.

## Смена ревизии

Создайте новый immutable ConfigMap с новым именем. При `helm upgrade` передайте новое `catalog.configMapName` и `catalog.expectedSha256` из проверенного локального каталога. При обращении к кластеру Helm отклоняет найденный изменяемый ConfigMap. Gate проверяет отпечаток при запуске и останавливает допуск, если Kubernetes заменяет смонтированную ревизию. Deployment использует `Recreate`, поэтому на время переключения API недоступен. Клиенту тоже следует закреплять утверждённый отпечаток. Он трактует сетевой сбой, ошибку или несовпадение ревизии как отсутствие допуска.

Для нескольких реплик чарт добавляет предпочтение размещения на разных узлах и бюджет добровольных выселений. Ротация каталога по-прежнему останавливает старую ревизию до старта новой. Допуск ограничивает число соединений, время чтения заголовков и тела, объём входящих данных и параллельность вычислений. При запуске Gate принимает до 256 субъектов и до 1536 файловых ссылок общим объёмом до 64 МиБ, включая вложенные сценарии и OCI-свидетельства. Повторные ссылки также расходуют бюджет. Проверьте новый каталог через `openwitness catalog-fingerprint` до переключения ревизии.

Для сбора метрик включите `metrics.enabled` на сборке Gate с поддержкой `--metrics`. Разрешение в `NetworkPolicy` даёт скрейперу доступ к TCP-порту Gate, включая маршруты допуска. Если скрейперу нужен только `/metrics`, направьте его через операторский прокси с разрешением на этот путь и разрешите доступ к Gate только этому доверенному прокси и утверждённым клиентам. [Бюджеты и метрики](platform.md#перегрузка-и-метрики)

## Проверять OCI-образы до создания Pod

`POST /v1/kubernetes/admission` принимает `admission.k8s.io/v1` `AdmissionReview`. Список `kubernetes_releases` в доверенном каталоге связывает namespace, полную ссылку на манифест платформы, субъект проверки, байты OCI-манифеста, конфигурацию образа и подписанное свидетельство. Для каждого контейнера API повторно проверяет подпись, свежесть, отзыв, digest и контракт. Учитываются обычные, init и ephemeral контейнеры. Kubernetes должен передать тегонезависимую ссылку вида `registry.example/mcp/tool@sha256:<platform-manifest>` и Pod с `nodeSelector` для `kubernetes.io/os: linux` и `kubernetes.io/arch: amd64` или `arm64`. [AdmissionReview](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/) · [Ссылки на образы](https://kubernetes.io/docs/concepts/containers/images/)

Добавьте в каталог существующую политику для одиночного сценария и укажите её имя в `subject`:

```json
{
  "namespace": "approved-mcp",
  "image": "registry.example/mcp/tool@sha256:<platform-manifest>",
  "platform": "linux/arm64",
  "subject": "example/mcp-tool",
  "manifest": "tool-manifest.json",
  "config": "tool-config.json",
  "attestation": "tool-attestation.json"
}
```

Разместите Gate за доверенным TLS-прокси с сертификатом на имя его Kubernetes Service. Зарегистрируйте `ValidatingWebhookConfiguration` с `clientConfig.service` для этого прокси, путём `/v1/kubernetes/admission` и утверждённым `caBundle`. Используйте `admissionReviewVersions: [v1]`, `failurePolicy: Fail`, `sideEffects: None`, `timeoutSeconds: 5` и правило `apiGroups: [""]`, `apiVersions: [v1]`, `operations: [CREATE, UPDATE]`, `resources: [pods, pods/ephemeralcontainers]`, `scope: Namespaced`. Ограничьте `namespaceSelector` именами проверяемых namespace. Gate, прокси и системные компоненты должны находиться вне этой области.

Webhook подтверждает допуск образа и полагается на доверенные API server, scheduler, node labels и runtime, который загружает запрошенный платформенный digest. Политики Pod Security, полномочия `pods/binding`, изменения команд запуска и сетевые ограничения управляются кластером. Docker-аудит nftables и автоматическая остановка нагрузки работают в отдельном локальном контроллере. Для webhook подходят свидетельства из изолированного Docker-профиля без сети. Сетевые профили Docker требуют своего контроллера исполнения. [OCI-пилот](oci-pilot.md)

Текущие исходники позволяют закрепить итоговый `spec` Pod через `pod_profile_sha256` в записи `kubernetes_releases`. Каталог поддерживает один профиль на пару из namespace и образа. Получите JSON Pod после применения defaults и мутаций в доверенном тестовом кластере с теми же настройками admission. Вычислите отпечаток командой `openwitness kubernetes-pod-profile --pod pod.json` и внесите его в каталог. Изменение команды, аргументов, service account, монтирований или состава контейнеров меняет отпечаток. Поле `nodeName`, которое назначает scheduler, исключено из отпечатка. Прежняя проверка запрещает задавать его при создании Pod. Если нагрузке не нужен токен service account, установите `automountServiceAccountToken: false`, чтобы исключить изменяющееся имя автоматически добавляемого тома. Контролируйте метаданные Pod, содержимое внешних ConfigMap и Secret и фактическую политику CNI средствами кластера. [Kubernetes Admission](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/) · [Токены service account](https://kubernetes.io/docs/reference/access-authn-authz/service-accounts-admin/)

Для допуска по нескольким сценариям задайте `suite` у субъекта каталога. В записи образа используйте `scenario_attestations` с путём к архиву `openwitness.suite-attestations/v1`. Каждый обязательный сценарий должен содержать свидетельство изолированного OCI-пилота для того же платформенного digest. Webhook допускает Pod после `allow` по всем сценариям в рамках общего бюджета проверки. [Наборы сценариев](qualification.md)

Если webhook отклоняет Pod по политике и возвращает HTTP 200, решение содержит UID запроса и код в `response.status.reason`. Недоступность каталога или самого API обрабатывает `failurePolicy: Fail`.

| Код | Что проверить |
| --- | --- |
| `OpenWitnessInvalidPodProfile` | Платформу, селекторы и профиль Pod, включая все типы контейнеров. |
| `OpenWitnessImageNotConfigured` | Точную ссылку на манифест, платформу и namespace в активном каталоге. |
| `OpenWitnessPodProfileMismatch` | Итоговый `spec` Pod и `pod_profile_sha256` в активном каталоге. |
| `OpenWitnessEvidenceRejected` | Политику, актуальность, подпись, отзыв или вердикт свидетельства. |
| `OpenWitnessVerificationBudgetExceeded` | Суммарную стоимость проверки образов Pod и число доверенных ключей. |

Для расследования сверьте `X-OpenWitness-Catalog-Sha256` с ревизией развёртывания. Ответы содержат фиксированные сообщения без подробностей состава каталога или свидетельства.
