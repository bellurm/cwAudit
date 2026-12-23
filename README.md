# Offline Linux Güvenlik Denetimi ve Erişim İzleme Aracı

**cwAudit — Offline Security Auditing, Anomaly Detection & Audit Log Integrity**

**Test durumu:** 50/50 başarılı, 0 başarısız, 0 atlanan.
Gerçek Docker Compose entegrasyonu dahil olmak üzere tüm otomatik testler tamamlanmıştır.
Ayrıntılı sonuçlar 9. bölümde yer almaktadır.

Bu proje, Ubuntu/Debian tabanlı Linux sistemlerinin ve Docker Container'larının güvenlik yapılandırmalarını incelemek, erişim loglarındaki şüpheli hareketleri tespit etmek ve sonuçları doğrulanabilir kayıtlar ile raporlamak için geliştirilmiştir. On-prem ve kapalı ağ (air-gapped) ortamları hedeflenmiştir.

Linux denetiminde Bash yerel sistem araçlarına erişmek, Python ise yapılandırılmış log işleme, politika, bütünlük ve raporlama için kullanılmıştır. CLI tercih edilerek ayrıca bir servis veya dinleyen port açma gereksinimi ortadan kaldırılmıştır. Çalışma sırasında internet bağlantısına, harici API'ye, ücretli bir servise, veritabanına veya üçüncü taraf Python paketlerine ihtiyaç duymaz. Docker kullanılacaksa motorun ve gerekli imajın önceden hazırlanmış olması gerekir.

> **Tasarım kararı:** Sistem üzerinde otomatik sıkılaştırma veya saldırgan engelleme yapılmaz. Araç mevcut durumu gözlemler, kanıtları kaydeder ve öneri üretir. Böylece denetim sırasında SSH erişimini, firewall kurallarını veya çalışan servisleri değiştirme riski alınmaz. Ancak, talep doğrultusunda cwRadar için kullanılan IDS-IPS sistemlerimizin çalışma mantığı ve örnek betikleri tarafınıza ücretsiz olarak iletilebilir; bu sayede bu proje daha kapsamlı bir hale getirilebilir. 

## İçindekiler

1. [Kurulum ve test aşamaları](#1-kurulum-ve-test-aşamaları)
2. [Mimari ve dosya yapısı](#2-mimari-ve-dosya-yapısı)
3. [Linux ve Docker güvenlik denetimleri](#3-linux-ve-docker-güvenlik-denetimleri)
4. [Gerçek ortamda kullanım](#4-gerçek-ortamda-kullanım)
5. [Docker Compose ile offline demo](#5-docker-compose-ile-offline-demo)
6. [Anomali tespiti](#6-anomali-tespiti)
7. [Audit log bütünlüğü ve kanıt dosyalarının güvenliği](#7-audit-log-bütünlüğü-ve-kanıt-dosyalarının-güvenliği)
8. [Raporlar ve sonuçları yorumlama](#8-raporlar-ve-sonuçları-yorumlama)
9. [Otomatik testler ve doğrulanan sonuçlar](#9-otomatik-testler-ve-doğrulanan-sonuçlar)
10. [Kapsam, sınırlar ve operasyonel notlar](#10-kapsam-sınırlar-ve-operasyonel-notlar)
11. [Yapay zekâ kullanım şeffaflığı](#11-yapay-zekâ-kullanım-şeffaflığı)

## 1. Kurulum ve test aşamaları

Aşağıdaki adımlar sırasıyla, **projenin kök dizininde** (`main.py`, `Dockerfile` ve `README.md` dosyalarının bulunduğu dizin) ve aynı terminalde uygulanabilir. Herhangi bir beklenmeyen hata alınırsa sonraki adıma geçmeden önce hata mesajı incelenmelidir. Docker olmadan da ilk dört aşama tamamlanabilir.

### 1.1. Ortamı ve proje dosyalarını hazırla

Python 3, Bash, GNU coreutils, findutils ve awk yeterlidir; `pip install` veya sanal ortam kurulumu gerekmez. Eksikse dağıtımın onaylı paket kaynağından önceden temin edilmelidir. Tam Linux denetimi için kullanılabilen sistem araçları [Gereksinimler](#gereksinimler) bölümünde listelenmiştir.

```bash
python3 --version
bash --version

# Yalnızca kendi test/proje kopyanızın kök dizininde uygulayın.
chmod -R go-w .
umask 077

# Her iki Bash betiğini ve tüm Python dosyalarını ayrı ayrı doğrulayın.
bash -n linux_audit.sh
bash -n demo.sh
python3 -m py_compile *.py
```

Özellikle ZIP'ten çıkarılan dosyaların grup/diğer kullanıcılar tarafından yazılabilir olması güvenli politika okumasının reddedilmesine neden olabilir. İzin düzenlemesi yalnızca proje kopyasına uygulanır; sistem dosyalarına uygulanmaz. Sözdizimi kontrolleri hata vermeden tamamlanmalıdır.

### 1.2. Linux denetimi ve Docker gerektirmeyen testler

```bash
# Yerel Linux güvenlik denetimini görüntüle (root yetkisi zorunlu değildir).
bash linux_audit.sh

# 49 otomatik test; Docker denetimi fixture ve mock verileriyle sınanır.
python3 test_system.py parser anomaly secure-io audit docker linux report integration compose
```

Beklenen test özeti:

```text
Ran 49 tests
OK
```

Yetkili yönetici, daha kapsamlı gerçek host görünürlüğü için güvenilir proje kopyasında ayrıca `sudo bash linux_audit.sh` çalıştırabilir. Denetim bulgularındaki WARN, FAIL veya UNKNOWN ifadeleri otomatik testin başarısız olduğu anlamına gelmez.

### 1.3. Merkezi uygulamayı ve rapor üretimini test et

```bash
# Her deneme için yeni ve özel bir çıktı dizini oluştur.
TEST_DIR=$(mktemp -d "$PWD/cwaudit-test.XXXXXX")

# Linux denetimi, Docker örnekleri, log analizi, hash zinciri ve raporlar.
python3 main.py audit --demo --output-root "$TEST_DIR"

# Bu çalışmanın iki raporunu görüntüle.
RUN_DIR=$(find "$TEST_DIR" -maxdepth 1 -type d -name 'run-*' -print -quit)
cat "$RUN_DIR/security_report.md"
python3 -m json.tool "$RUN_DIR/security_report.json"
```

Örnekler değişmediğinde **14 erişim olayı, 7 anomali, 21 zincir kaydı, Audit=VALID** beklenir. Host'a göre Linux/Docker bulgularının toplamı değişebilir. `STATUS=completed_with_limitations` izole veya sınırlı yetkili ortamlar için normaldir. `STATUS=incomplete` ise hata/eksik çalışma gösterir.

### 1.4. Log bütünlüğünü doğrula ve negatif test yap

Bir önceki adımdaki `RUN_DIR` üzerinden:

```bash
# Orijinal zincir doğrulanmalı.
python3 main.py verify \
  --log "$RUN_DIR/evidence/audit.jsonl" \
  --checkpoint "$RUN_DIR/references/checkpoint.json"

# Orijinale dokunmadan son kaydı silinmiş bir test kopyası oluştur.
sed '$d' "$RUN_DIR/evidence/audit.jsonl" > "$RUN_DIR/evidence/tampered.jsonl"

python3 main.py verify \
  --log "$RUN_DIR/evidence/tampered.jsonl" \
  --checkpoint "$RUN_DIR/references/checkpoint.json"
```

Beklenen çıktılar sırasıyla:

```text
VALID Records=21 FinalHash=...
VERIFY FAILED: Record count mismatch: expected 21, found 20
```

İkinci komutun başarısız olması (çıkış kodu 1) negatif testin başarıyla sonuçlandığını gösterir.

### 1.5. Gerçek Docker ortamını hazırla

Bu adım **gerçek Compose demosu ve 50. test** için gereklidir. Docker Engine ve Compose v2 daha önce kurulmuşsa tekrar kurulum yapılmasına gerek yoktur.

```bash
docker --version
docker compose version
docker --host unix:///var/run/docker.sock info
```

Docker kurulu değilse hazırlık ortamında dağıtıma uygun [Ubuntu](https://docs.docker.com/engine/install/ubuntu/) veya [Debian](https://docs.docker.com/engine/install/debian/) kurulum adımlarıyla Engine ve Compose eklentisi temin edilmelidir. Kapalı ağda kurulum paketleri önceden sağlanır. Yerel socket'e erişim, kurum tarafından yetkilendirilmiş normal kullanıcıyla yapılmalıdır; `demo.sh` sudo ile çalıştırılmaz.

<details>
<summary>Docker kurulmuş ancak servis veya kullanıcı erişimi hazır değilse</summary>

Yalnızca yetkili test ortamında, gerekli olduğu durumda Docker servisini başlatın:

```bash
sudo systemctl start docker
```

Normal kullanıcı yerel socket'e erişemiyorsa yöneticiye başvurun. Kendi yetkili test makinenizde, kurum politikası izin veriyorsa kullanıcı üyeliği şu şekilde tanımlanabilir:

```bash
sudo usermod -aG docker "$USER"
newgrp docker
docker --host unix:///var/run/docker.sock info
```

Docker grubunun root seviyesinde yetkiye sahip olduğu unutulmamalıdır. Socket'i herkese yazılabilir yapmayın.

</details>

**Seçenek A — Yerel/proje imajı hazır değilse (bir defalık hazırlık):**

```bash
# Temel imaj yerelde yoksa internet erişimi olan hazırlık makinesinde indir.
if ! docker --host unix:///var/run/docker.sock image inspect python:3.12-slim-bookworm >/dev/null 2>&1; then
    docker --host unix:///var/run/docker.sock pull python:3.12-slim-bookworm
fi

# Yerel temel imajdan proje imajını oluştur:
docker --host unix:///var/run/docker.sock build \
  --pull=false --network=none -t cwaudit:local .
```

**Seçenek B — Kapalı ağda önceden hazırlanmış imaj arşivi verilmişse:**

```bash
sha256sum -c cwaudit-image.tar.sha256
docker --host unix:///var/run/docker.sock load -i cwaudit-image.tar
```

B seçeneğinde özgün imaj arşivi ve güvenilir checksum dosyası önceden temin edilmiş olmalıdır. Arşiv oluşturma/aktarma işlemi [Docker Compose ile offline demo](#5-docker-compose-ile-offline-demo) bölümünde açıklanmıştır. A ve B alternatiflerdir; ikisini de uygulamak gerekmez. Güncel kaynak koduyla eşleşen proje imajı zaten yüklüyse her ikisi de atlanabilir.

Her iki durumda da demo öncesi imajı kontrol edin:

```bash
docker --host unix:///var/run/docker.sock image inspect cwaudit:local
```

### 1.6. Gerçek Docker Compose demosu ve nihai test paketi

```bash
# İki gerçek izole container oluştur, denetle, raporla ve temizle.
bash demo.sh

# Tüm 50 test; gerçek Docker testi atlanamaz.
python3 test_system.py all docker-runtime
```

Beklenen sonuç: gerçek container toplama işlemi için `Containers=2 CollectionErrors=0`, `Audit=VALID` ve test sonunda:

```text
Ran 50 tests
OK
```

Demo raporları terminalde yazdırılan `DEMO_DIR` yolunun altındaki `output/run-*/` dizininde saklanır. İnternet bağlantısı yalnızca ihtiyaç duyulan ilk kurulum/imaj hazırlığında kullanılır; hazırlanmış yerel imajla demo sırasında pull veya build yapılmaz.

## 2. Mimari ve dosya yapısı

```text
cwAudit/
├── main.py                  # Merkezi CLI ve çalışma akışı
├── linux_audit.sh           # Yerel Linux güvenlik kontrolleri
├── docker_audit.py          # Docker yapılandırma denetimi
├── log_parser.py            # SSH / Nginx / API log ayrıştırma
├── anomaly_detector.py      # Kural tabanlı anomali tespiti
├── audit_log.py             # SHA-256 zinciri ve bütünlük doğrulama
├── secure_io.py             # Güvenli dosya işlemleri, JSON ve olay kimlikleri
├── report_generator.py      # JSON ve Markdown raporları
├── test_system.py           # unittest tabanlı otomatik testler
├── Dockerfile              # Yerel çalıştırma imajı
├── compose.yaml            # İzole demo container'ları
├── demo.sh                 # Gerçek Compose demosunun merkezi betiği
├── .dockerignore           # İmaja girebilecek dosyaların sınırlandırılması
├── policies/
│   └── anomaly_policy.json
├── samples/
│   ├── ssh.log
│   ├── nginx.log
│   ├── api.jsonl
│   └── docker/
│       ├── hardened.json
│       └── misconfigured.json
└── README.md
```

```text
                         main.py
                            │
          ┌─────────────────┼─────────────────┐
          │                 │                 │
  linux_audit.sh     docker_audit.py     log_parser.py
          │                 │                 │
          │                 │                 ▼
          │                 │       anomaly_detector.py
          │                 │                 │
          │                 │                 ▼
          │                 │          audit_log.py
          │                 │       oluştur + doğrula
          └─────────────────┴─────────────────┘
                            │
                  report_generator.py
                            │
                     JSON / Markdown
```

`secure_io.py` ortak veri ve dosya güvenliği işlevlerini sağlar. `main.py`, Linux ve Docker denetimlerini erişim logu işleme zincirinden bağımsız yürütür. Örneğin Docker denetimi başarısız olsa da geçerli loglar işlenir ve rapor eksik çalışma durumunu belirtir. Log ayrıştırma veya anomali tespiti tamamlanamazsa eksik veri üzerinden doğrulanmış bir audit zinciri oluşturulmaz.

### Gereksinimler

- Hedef platform: Ubuntu/Debian tabanlı Linux; Kali Linux üzerinde entegrasyon testleri gerçekleştirilmiştir.
- Python 3 (container imajında Python 3.12), Bash, GNU coreutils, findutils, awk.
- Tam Linux görünürlüğü için ortamda ilgili araçların bulunması gerekir: `sshd`, `ss`, `ufw`, `nft`, `iptables` ve `ip6tables`. Her aracın aynı anda kurulu olması zorunlu değildir.
- Gerçek Docker denetimi/demo için erişilebilir yerel Docker Engine ve Compose v2; `docker.sock` erişimine sahip yetkili kullanıcı.

Eksik sistem araçları kendiliğinden kurulmaz. Kontrol edilemeyen kriterler `UNKNOWN` olarak raporlanır. Root olmayan kullanıcılarla çalışılabilir; bazı host kontrolleri için yetkili erişim gerekir.

## 3. Linux ve Docker güvenlik denetimleri

### Linux denetimi — `linux_audit.sh`

| Kontrol | İncelenen kriterler |
| --- | --- |
| SSH | Etkin genel `sshd -T` yapılandırması: root/parola/keyboard-interactive erişimi, boş parola, açık anahtar doğrulaması, X11 yönlendirme. |
| Dinleyen portlar | TCP/UDP soketleri, bind adresleri ve erişilebildiği ölçüde süreç bilgisi. |
| Firewall | UFW, nftables, iptables ve ip6tables INPUT politikaları ve seçili erişim kuralları. |
| Ayrıcalıklı hesaplar | Yerel UID 0 hesapları; varsayılan onaylı hesap `root`. |
| Kritik dosyalar | `passwd`, `group`, `shadow`, `gshadow`, `sudoers` ve `sshd_config` için seçili sahiplik, grup ve izin denetimleri. |
| SUID/SGID | Ayrıcalıklı dosyaların envanteri, grup/diğer kullanıcıların yazma yetkisi, isteğe bağlı onaylı yol listesi. |

Modül dört sütunlu TSV üretir: `status`, `check_id`, `evidence`, `recommendation`. Merkezi çalıştırıcı bu çıktıyı rapora dönüştürür.

Yalnızca Linux denetimini terminalde görmek için (güvenilir ve yönetici kontrolündeki proje kopyasında):

```bash
sudo bash linux_audit.sh
```

SUID/SGID dosyaları her sistemde farklı olabileceği için evrensel bir onay listesi kullanılmaz. Yönetici, inceleyip onayladığı mutlak yolları her satıra bir yol olacak şekilde bir metin dosyasına yazar ve `--suid-allowlist` ile verir. Örneğin:

```bash
python3 main.py audit --skip-docker --suid-allowlist ./policies/suid_allowlist.txt
```

Bu liste kullanıcı tarafından sağlanır; repo içinde hazır bir onaylı sistem envanteri bulunmaz. Liste olmadığında dosyaların yetkilendirilmesi `UNKNOWN`, liste dışında olmaları `WARN`, grup/diğer kullanıcılar tarafından yazılabilmeleri `FAIL` olarak değerlendirilir. Onay, yalnızca dosya yoluna dayanır; binary içeriğinin güvenilirliğini kanıtlamaz. Varsayılan SUID taraması `/` altında `find -xdev` ile yapılır. `--scan-root /path` yalnızca bu taramanın kapsamını değiştirir.

### Docker denetimi — `docker_audit.py`

Yerel Unix socket üzerinden salt okunur `docker ps` ve `docker inspect` toplama işlemleri yapar veya önceden alınmış yerel JSON snapshot'ını inceler. Uzak Docker bağlantısı/registry erişimi bu modülün parçası değildir.

İncelenen başlıca kriterler: privileged mod, yapılandırılmış kullanıcı, Linux capabilities, no-new-privileges, seccomp/LSM bilgileri, salt okunur root filesystem, namespace'ler, hassas host mount'ları ve kontrol socket'leri, yayınlanan portlar, cihaz erişimleri ve CPU/bellek/PID sınırlarıdır. Toplanan çıktıda denetim için gerekli alanlar seçilir; environment değişkenleri, komut argümanları ve etiketler varsayılan olarak aktarılmaz.

- `samples/docker/hardened.json`: daha sıkı yapılandırılmış sentetik örnek.
- `samples/docker/misconfigured.json`: bilerek güvensiz bırakılmış sentetik örnek; gerçek bir privileged container başlatılmaz.
- Yerel/import edilmiş gerçek container konfigürasyonları sentetik örneklerden raporda ayrı kaynak etiketleriyle gösterilir.

## 4. Gerçek ortamda kullanım

### Merkezi CLI

```bash
python3 main.py --help
python3 main.py audit --help
python3 main.py verify --help
```

<details>
<summary>Tüm merkezi CLI seçenekleri</summary>

| Seçenek | Ne zaman kullanılır? |
| --- | --- |
| `audit --demo` | Yerleşik örnek loglarla ve Docker fixture'larıyla tekrar edilebilir gösterim. |
| `--ssh PATH`, `--nginx PATH`, `--api PATH` | Gerçek yerel log dosyaları; aynı seçenek farklı dosyalar için tekrarlanabilir. |
| `--input-manifest PATH` | Farklı host ve log yakalamalarına ait girişleri tek çalışmada tanımlamak için JSON dosyası. |
| `--docker-inspect PATH` | Yerel Docker inspect JSON/snapshot dosyasını kullanmak için (tekrarlanabilir). |
| `--docker-live` | Ayrıca yerel Docker daemon'undan veri toplamak için. Demo dışında, snapshot verilmezse bu toplama varsayılan olarak yapılır. |
| `--docker-socket PATH`, `--container ID` | Yerel Unix socket'i veya denetlenecek container ID'lerini (12–64 küçük harfli hex karakter) belirtmek için. |
| `--skip-docker`, `--skip-linux` | İlgili denetimi bilerek kapsam dışında bırakmak için. |
| `--scan-root PATH`, `--suid-allowlist PATH` | Yalnızca SUID/SGID tarama kapsamını veya onay politikasını belirlemek için. |
| `--policy PATH` | Anomali tespitinin varsayılan eşik ve ağ politikalarını değiştirmek için. |
| `--output-root PATH` | Çıktıların saklanacağı özel dizin; varsayılan `reports`. |
| `--timeout SECONDS` | Merkezi çalıştırıcıdaki her alt süreç için zaman aşımı (varsayılan 600 saniye). |
| `--fail-on-findings` | Operasyonel olarak tamamlanan bir çalışmada herhangi bir FAIL bulgusu varsa 1 çıkış kodu döndürmek için. |

</details>

Örnekler (dosya yolları ortama göre değiştirilmelidir):

```bash
# ISO zaman damgalı SSH logunu journal üzerinden oku; Docker gerekmiyor.
set -o pipefail
sudo journalctl -u ssh -o short-iso --no-pager |
  python3 main.py audit --ssh - --skip-docker --log-id ssh-capture-001

# Klasik auth.log: dosyanın gerçek yılı ve UTC offset'i belirtilmeli.
python3 main.py audit --ssh ./logs/auth.log --ssh-year 2026 \
  --ssh-offset=+03:00 --skip-docker

# Birden fazla erişim kaynağı ve yerel Docker snapshot'ı.
python3 main.py audit --nginx ./logs/access.log --api ./logs/api.jsonl \
  --docker-inspect ./inspect.json

# Yalnızca gerçek Linux ve yerel Docker yapılandırma denetimleri.
python3 main.py audit
```

Son örnekte erişim logu verilmediği için anomali ve hash zinciri üretimi atlanır. Docker bulunmadığı bir ortamda gerçek denetim için `--skip-docker` kullanılabilir. `--demo` sentetik erişim loglarını kullanır; aynı çalışmada gerçek SSH/Nginx/API loglarıyla karıştırılmaz.

### Log formatları ve kaynak kimlikleri

`log_parser.py`, SSH kabul/başarısız kimlik doğrulama ve geçersiz kullanıcı mesajlarını (ISO timestamp veya klasik syslog), Nginx common/combined access loglarını ve satır başına bir JSON nesnesi içeren API loglarını destekler. API logu bir dosya girdisidir; uzak bir API'ye istek yapılmaz, API sunucusu başlatılması gerekmez.

Örnek API JSONL satırı:

```json
{"timestamp":"2026-12-22T12:00:00Z","ip":"192.0.2.10","method":"GET","path":"/health","status":200,"hostname":"server-a","username":"demo"}
```

`timestamp`, `ip`, `method`, `path`, `status` zorunlu; `hostname` ve `username` isteğe bağlıdır. Saat dilimi içeren tarih değerleri UTC'ye dönüştürülür. Klasik SSH logunda yıl/offset eksik olduğundan `--ssh-year` ve `--ssh-offset` birlikte verilmelidir. HTTP query string ve istek gövdesi kaydedilmez.

<details>
<summary>Birden fazla host ve log yakalaması: olay kimliği ve manifest</summary>

Normalize edilmiş olaylarda zaman, kaynak, IP, kullanıcı, host, log yakalama kimliği, satır numarası, olay türü ve ilgili ayrıntılar bulunur. `event_id` bu alanlardan SHA-256 ile deterministik olarak üretilir. Host bilgisi yoksa tahmin edilmez. `--host` ve `--log-id` tek bir gerçek girdi için verilebilir; çoklu girdide aşağıdaki manifest tercih edilir.

```json
[
  {"source":"ssh","path":"logs/ssh.log","host":"server-a","log_id":"ssh-001"},
  {"source":"nginx","path":"logs/access.log","host":"server-b","log_id":"nginx-001"}
]
```

```bash
python3 main.py audit --input-manifest ./inputs.json --skip-docker
```

Manifest içindeki göreli yollar manifestin bulunduğu dizine göre çözülür. Aynı yakalama tekrar işleniyorsa sabit `log_id` kullanılması, farklı yakalamalar için farklı kimlikler verilmesi önerilir. Dosya girdisinde varsayılan kimlik yol/cihaz/inode bilgisine; stdin'de rastgele yakalama kimliğine dayanır. Olay kimliği kaynak sunucuyu doğrulayan dijital imza değildir.

</details>

## 5. Docker Compose ile offline demo

### Bir defalık imaj hazırlığı

Docker Engine ve Compose v2 önceden kurulmuş olmalıdır. Demo yerel Unix socket üzerinden, yetkili root olmayan bir kullanıcıyla çalışır. Rootful Linux Docker ve normal UID/GID eşlemesi hedeflenmiştir; rootless veya user namespace remap kullanılan sistemlerde bind mount sahiplikleri farklılık gösterebilir.

İmajı oluşturma ve önceden hazırlanmış imajı yükleme komutları [1.5. Gerçek Docker ortamını hazırla](#15-gerçek-docker-ortamını-hazırla) bölümündedir. Dockerfile içinde apt/pip yüklemesi bulunmaz; kaynak kodu değiştiğinde imaj yeniden oluşturulmalıdır.

Tamamen kapalı hedef ortama taşımak için hazırlanmış imaj arşivlenebilir:

```bash
docker --host unix:///var/run/docker.sock save -o cwaudit-image.tar cwaudit:local
sha256sum cwaudit-image.tar > cwaudit-image.tar.sha256
```

Arşiv ve özgün checksum güvenilir bir kanalla, uyumlu mimarideki hedefe aktarılır. Hedefte:

```bash
sha256sum -c cwaudit-image.tar.sha256
docker --host unix:///var/run/docker.sock load -i cwaudit-image.tar
```

Checksum dosyasının bütünlüğü bağımsız korunmalıdır; arşiv ve checksum birlikte değiştirilirse tek başına doğrulama yeterli değildir. İmaj yoksa `demo.sh`, proje kökündeki `cwaudit-image.tar` adlı yerel arşivi yüklemeyi de deneyebilir. Bu arşiv de önce güvenilirliği doğrulanmış olmalıdır. İmaj arşivi kaynak kod reposuna dahil olmak zorunda değildir; kapalı hedefe güvenilir bir yerel aktarım kanalıyla ayrıca sağlanabilir.

### Tek komutla demo

```bash
bash demo.sh
```

Betik, önceden yüklenmiş `cwaudit:local` imajından benzersiz bir Compose projesi oluşturur:

1. **target:** Zararsız, bekleme yapan gerçek bir container başlatır.
2. **auditor:** Başlatılmadan önce yapılandırması alınır. Host, hem target hem auditor için seçili inspect alanlarını özel bir `input/live.json` dosyasına kaydeder.
3. Auditor, iki sentetik Docker fixture'ını, gerçek inspect snapshot'ını ve sentetik erişim loglarını analiz eder; çıktıları host tarafındaki özel `output/` dizinine yazar.
4. Demo bitince sadece bu çalışmaya ait container'lar kaldırılır; kanıt ve rapor dosyaları saklanır.

Host tarafındaki raporlar terminalde yazdırılan `DEMO_DIR` altında `output/run-*/` dizinindedir. Container'ın yazdırdığı `/output/...` yolları bu host bind mount'unun içindeki yolları ifade eder.

### Demo izolasyon politikası

| Politika | Uygulama ve amaç |
| --- | --- |
| Ağ | `network_mode: none`, yayınlanan port yok; container'lar dış ağ bağlantısı için yapılandırılmaz. |
| İmaj | `pull_policy: never`, `--no-build --pull never`; demo imaj indirme veya build yapmaz. |
| Kullanıcı | Host kullanıcısının root olmayan UID/GID değerleri. |
| Ayrıcalıklar | `privileged: false`, `cap_drop: [ALL]`, `no-new-privileges:true`. |
| Dosya sistemi | Salt okunur root filesystem; sınırlı `/tmp` tmpfs (noexec, nosuid, nodev). |
| Mount | Yalnızca o çalışmaya özel read-only girdi ve yazılabilir çıktı dizini; geniş host mount'u veya Docker socket mount'u yok. |
| Kaynaklar | 256 MiB bellek, 1 CPU, 64 PID, private IPC/cgroup namespace; otomatik restart yok. |

Docker socket erişimi yalnızca host tarafındaki toplama/betiktedir; container'a aktarılmaz. Docker grubuna üyelik yüksek (root seviyesinde) yetki verdiği için yalnızca yetkilendirilmiş kullanıcılar kullanılmalıdır. Ayrıntı: [Docker Linux post-installation](https://docs.docker.com/engine/install/linux-postinstall/).

## 6. Anomali tespiti

`anomaly_detector.py` verileri zaman sırasına dizer, doğrulanmış aynı olay kimliklerini sayaçlarda tek sayar ve ilgili IP/hesap/servis/host kapsamında değerlendirir. Audit zincirine alınan normal kayıtların orijinal birleştirme sırası ve tekrarları korunur.

Varsayılan olarak eşzamanlı 60 saniye, 30 dakika ve 24 saatlik kayan pencereler kullanılır. Böylece yalnızca ani yoğunluklar değil, birkaç dakika aralıklı veya güne yayılan denemeler de uygun geçmiş veriler varsa tespit edilebilir.

| Kural ailesi | Tespit edilen davranışlar |
| --- | --- |
| SSH girişleri | Aynı IP'den brute-force, çoklu hesabı hedefleyen girişimler, bir hesabı hedefleyen farklı IP'ler/toplam başarısız girişler, geçersiz kullanıcı. |
| SSH korelasyonu | Başarısızlık sonrası başarılı giriş (aynı IP/hesap, farklı IP'ler veya hesap geneli); izlenen ayrıcalıklı hesap girişi. |
| IP politikası | Servise özel izin/yasak ağ listesine aykırı olay; yasak liste önceliklidir. |
| HTTP davranışı | Yoğun istek, tekrarlanan 401/403, kullanıcı bazlı erişim reddi, farklı 403/404 yollarının taranması, 5xx yoğunluğu. |
| HTTP içerik göstergeleri | Path traversal göstergesi, hassas yol isteği, izlenen HTTP metodu (ör. TRACE/CONNECT). |

Toplam 18 kural vardır. Örneğin aynı IP'den SSH başarısız giriş eşiği 60 saniyede 3, 30 dakikada 5 ve 24 saatte 10'dur. Başarısız girişler sonrasında başarılı giriş HIGH seviyesinde işaretlenebilir. Bulgular tetikleyen olay kimliğini, zamanını, kuralı, önem seviyesini ve eşik/pencere kanıtını içerir.

### Politika yapılandırması

`policies/anomaly_policy.json` demo için örnek ağ politikasıdır; gerçek sistemin evrensel güvenlik politikası değildir. Demo dışında `--policy` verilmezse kodun varsayılan eşikleri kullanılır ve ek IP allow/block listesi uygulanmaz.

Örnek özel politika (`policies/custom_policy.json` adıyla kaydedilebilir):

```json
{
  "allowed_networks": {"ssh": ["192.0.2.0/24"]},
  "blocked_networks": {"nginx": ["192.0.2.11/32"]},
  "ssh_failure_threshold": 4
}
```

```bash
python3 main.py audit --demo --policy ./policies/custom_policy.json
```

Politika JSON'unda sadece değiştirilecek üst düzey ayarlar belirtilir. Diğerleri varsayılandan alınır. `additional_windows` verilirse ek pencere listesinin tamamının yerini alır; değerleri `[]` yaparak ek pencereler kapatılabilir. Uygulanan politika ve tüm etkin eşikler her çalışmada kanıt dizinine kaydedilir. IP politikaları yalnızca tespit amaçlıdır, firewall kuralı oluşturmaz.

## 7. Audit log bütünlüğü ve kanıt dosyalarının güvenliği

Normal olaylar ve üretilen anomali bulguları `audit_log.py` tarafından JSONL biçiminde hash zincirine alınır. Her kayıt sıra numarası (`sequence`), bir önceki kayıt hash'i (`previous_hash`), tüm olay içeriği (`event`) ve kendi SHA-256 hash'i (`hash`) ile saklanır.

```text
Genesis (64 sıfır) → Kayıt 1 hash'i → Kayıt 2 hash'i → ... → Son hash
                                                               │
                                                   checkpoint.json
                                                (sürüm, sayı, son hash)
```

Her kayıt hash'i sıralanmış, sabit JSON temsili üzerinden hesaplanır. Doğrulayıcı tüm hash bağlantılarını, sıra numaralarını, olay kimliklerini, toplam sayıyı ve son hash'i özgün checkpoint ile karşılaştırır. Kayıt değişikliği, silme, yeniden sıralama, ekleme ve yeniden hesaplanmış zincir özgün referans korunduğu sürece fark edilebilir.

Yeni bir rapor oluşturulurken doğrulama otomatik yapılır. Önceden oluşmuş bir kaydı yeniden doğrulamak için (terminaldeki gerçek `RUN_DIR` yolunu kullanın):

```bash
python3 main.py verify \
  --log reports/run-EXAMPLE/evidence/audit.jsonl \
  --checkpoint reports/run-EXAMPLE/references/checkpoint.json
```

`VALID` bütünlüğün referansla eşleştiğini; `VERIFY FAILED` doğrulanamadığını bildirir.

Dosya güvenliği için özel dizinler `0700`, yeni dosyalar `0600` izinle oluşturulur; normal yazım sonunda dosyalar `0400` durumuna geçirilir. Mevcut çıktıların üzerine yazılmaz ve çıktı yollarında sembolik bağlantılar takip edilmez. Zincir kayıtları, politika ve checkpoint dosyalarının normal dosya, root veya işlemi çalıştıran kullanıcı sahipliğinde ve grup/diğer kullanıcılar tarafından yazılamaz olması gerekir.

**Güven sınırı (tamper-evident):** Salt okunur izin, mutlak değiştirilemezlik sağlamaz. Aynı UID veya root dosyaları değiştirebilir/silebilir. Zincir ve checkpoint birlikte ele geçirilirse SHA-256 tek başına tahrifatı kanıtlayamaz. Gerçek dağıtımda özgün checkpoint ayrı güven alanında/korunmuş offline depoda saklanmalı ve kayıtların yedeği tutulmalıdır. Hash kapsamı normalize edilmiş erişim olayları ve anomali kayıtlarıdır; orijinal ham loglar veya Linux/Docker raporunun tamamı değildir.

## 8. Raporlar ve sonuçları yorumlama

Her çalıştırma yeni bir dizin oluşturur. Önceki raporlar üzerine yazılmaz. Çıktı yolları terminalde `RUN_DIR`, `JSON` ve `Markdown` alanlarıyla gösterilir.

```text
reports/run-.../
├── security_report.json           # Makine tarafından işlenebilir rapor
├── security_report.md             # Okunabilir rapor
├── evidence/
│   ├── linux_audit.tsv
│   ├── docker_001.json            # Denetim kaynağı başına snapshot
│   ├── events_001_ssh.jsonl         # Girdi başına normalize olaylar
│   ├── events.jsonl               # Birleştirilmiş olaylar
│   ├── anomalies.jsonl
│   ├── policy.json
│   ├── policy_effective.json
│   └── audit.jsonl
├── diagnostics/                   # Alt süreç ve parser hata/özet çıktıları
└── references/
    └── checkpoint.json
```

Gösterilen dosyalar ilgili aşamalar çalıştırıldığında oluşur. Her iki rapor aynı bulgu koleksiyonunu, kanıtları, önerileri, kaynak ayrımını, anomali özetini, aşamaların durumunu ve bütünlük sonucunu içerir.

| Bulgu durumu | Anlamı |
| --- | --- |
| PASS | İlgili kontrolün seçili kriteri karşılanmıştır. |
| WARN | Politika uyumsuzluğu veya inceleme gerektiren durum. |
| FAIL | Seçili güvenlik kriteri karşılanmamıştır. |
| UNKNOWN | Kontrol için yeterli bilgi, araç, yetki veya kapsam yoktur. PASS olarak değerlendirilmez. |

| Çalışma durumu | Anlamı |
| --- | --- |
| `completed` | Denetim operasyonel olarak tamamlanmıştır; FAIL bulgusu olabilir. |
| `completed_with_limitations` | Çalışma tamamlandı, ancak kapsam/yetki/bilgi sınırlamaları vardır. |
| `incomplete` | Bir aşama hata vermiş veya gerekli veri olmadığı için engellenmiştir. |

`main.py audit` için çıkış kodu 0 operasyonel tamamlanmayı, 2 geçersiz argüman/eksik çalışma/hata durumunu, 1 ise `--fail-on-findings` ile tamamlanan çalışmada FAIL bulunduğunu ifade eder. `verify` için 0 geçerli, 1 doğrulanamayan bütünlük sonucudur. Hatalı CLI kullanımı 2, kullanıcı kesintisi 130 olabilir.

Demo sırasında `misconfigured.json` içindeki kasıtlı hatalar FAIL olarak görülmelidir. Bunlar gerçek host'ta tespit edilmiş olaylar değildir. `completed_with_limitations` de özellikle non-root ve izole container ortamlarında beklenebilir.

## 9. Otomatik testler ve doğrulanan sonuçlar

Testler Python `unittest` ile yazılmıştır; harici test kütüphanesi gerekmez. Geçici özel çalışma dizinleri, sentetik kayıtlar ve mock'lar kullanılır. Testler host üzerindeki gerçek proje dizininden çalıştırılmalıdır.

Test sonuçları ai-logs/ klasörü içerisinde 'test_outputs.txt' isimli dosya içerisinde bulunmaktadır.

```bash
python3 test_system.py --help                 # Detaylı yardım
python3 test_system.py --list                 # Test grupları ve metotlar
python3 test_system.py parser anomaly audit   # Seçili gruplar
python3 test_system.py all --quiet            # Kompakt çıktı
python3 test_system.py docker-runtime        # Gerçek Compose testi zorunlu
python3 test_system.py all docker-runtime    # 50 test; runtime atlanamaz
```

| Grup | Adet | Kapsam |
| --- | ---: | --- |
| parser | 6 | Format doğrulama, zaman, olay kimlikleri ve gizlilik |
| anomaly | 8 | Hızlı/yavaş girişimler, korelasyon, host ayrımı ve politika |
| secure-io | 5 | İzinler, symlink, mevcut dosyayı koruma ve geçersiz JSON |
| audit | 6 | Hash zinciri, kayıt değiştirme/silme/sıralama ve checkpoint |
| docker | 8 | Güvenli/güvensiz fixture, veri filtreleme, eksik metadata, yerel toplama mock'u |
| linux | 4 | Bash sözdizimi, gerçek salt okunur denetim, SUID politikası, TSV |
| report | 3 | JSON/Markdown tutarlılığı, durum ayrımı ve üzerine yazma reddi |
| integration | 8 | Uçtan uca CLI, provenance, kısmi hata senaryoları |
| compose | 1 | Statik Compose izolasyon kontrolleri |
| docker-runtime | 1 | Gerçek Compose demosu ve container yapılandırma denetimi |
| **Toplam** | **50** | |

Varsayılan tüm testler seçildiğinde Docker CLI/socket/Compose veya yerel imaj bulunmazsa gerçek Docker testi atlanabilir. `docker-runtime` açıkça seçildiğinde bu eksiklik test hatası olur; sessizce atlanmaz. Gerçek Docker olmadan diğer 49 test çalıştırılabilir.

### Gerçek test kaydı

Paylaşılan test kaydında Kali Linux Rolling (x86_64), Docker Engine 28.5.2 ve Docker Compose 2.40.3 ortamında alınan sonuçlar:

| Senaryo | Doğrulanan sonuç |
| --- | --- |
| Bash ve Python sözdizimi | Başarılı |
| Docker gerektirmeyen test paketi | 49/49 başarılı (2,534 sn) |
| Merkezi demo | 14 normalize olay, 7 anomali, 21 zincir kaydı; audit VALID |
| Değiştirilmemiş zincirin yeniden doğrulanması | VALID |
| Son kaydın silindiği kopya | VERIFY FAILED — beklenen 21, bulunan 20 |
| Gerçek Docker Compose demosu | 2 container oluşturuldu; 0 toplama hatası; audit VALID; container'lar kaldırıldı |
| Tam test paketi (gerçek Docker dahil) | **50/50 başarılı, 0 başarısız, 0 atlanan (5,492 sn)** |

Demo bulgularının sayısı Linux ortamına ve denetlenen Docker yapılandırmalarına göre değişebilir. Örnek log ve politika değişmediğinde 14 olay / 7 anomali / 21 kayıt beklenir.

Manuel bütünlük doğrulaması ve son kayıt silme testi için [1.4. Log bütünlüğünü doğrula ve negatif test yap](#14-log-bütünlüğünü-doğrula-ve-negatif-test-yap) adımındaki komutları kullanın.

## 10. Kapsam, sınırlar ve operasyonel notlar

- **Offline çalışma:** Uygulama harici servislerle bağlantı kurmaz; Docker imajı ve bağımlılıklar önceden sağlanmalıdır. Kapalı ağda online kurulum yapılması beklenmez. Gerçek Docker demosunun ağ izolasyonu Compose yapılandırması ile sağlanır.
- **Linux:** SSH Match kuralları, gerçek servis erişilebilirliği, firewall kural zincirlerinin tamamı, harici kimlik sağlayıcıları, sudo komut izinleri, ACL ve ayrıcalıklı binary'nin içerik bütünlüğü eksiksiz değerlendirilmez. Demo container'ındaki Linux denetimi host'u değil o container'ın erişilebilir ortamını gösterir.
- **Docker:** Inspect verisi yapılandırma anlık görüntüsüdür; etkin UID, kernel/LSM enforcement, ağ erişilebilirliği veya bind mount içeriği için bağımsız runtime attestation değildir. Docker testleri gerçek Compose çalışmasını ve seçili yapılandırma kontrolünü doğrular.
- **Anomaliler:** Kural tabanlı göstergeler kesin saldırı kanıtı değildir. NAT/proxy, eksik geçmiş, zaman damgası, paylaşımlı IP ve log içeriği sonuçları etkiler. IP adresi doğrulanmış cihaz kimliği değildir; DHCP/ARP/IP spoofing gibi ağ katmanı olayları mevcut loglardan kesin tespit edilmez. Araç otomatik engelleme yapmaz.
- **Ölçek:** Araç toplu log analizi içindir; sürekli çalışan daemon, gerçek zamanlı SIEM veya yüksek hacimli sınırsız log akışı için tasarlanmamıştır. Pencere analizi için ilgili geçmiş girdide bulunmalıdır.
- **Rapor güvenliği:** Raporlar host adları, IP, kullanıcı, dosya yolları ve benzeri operasyonel metadata içerebilir. Çalışma dizinlerini, gerçek logları, üretilmiş raporları ve politikadaki kuruma özel bilgileri açık GitHub reposuna yüklemeyin; yalnızca sentetik örnekler paylaşılmalıdır.

**Sık karşılaşılan hatalar:** Politika dosyası/dizini grup veya diğer kullanıcılar tarafından yazılabiliyorsa güvenli okuma reddedilir (ör. arşivden çıkarılan demo politikasında `chmod go-w policies policies/anomaly_policy.json`). Mevcut bir çıktı kökü kullanılacaksa o kullanıcıya ait, grup/diğer erişimine kapalı bir dizin olmalıdır (`0700`). Docker socket erişimi yoksa yetkili kullanıcı ve yerel motor kontrol edilmeli; socket izinleri herkese açılmamalıdır. `demo.sh` sudo ile çalıştırılmamalıdır. Eksik yerel imaj halinde [imaj hazırlığı](#5-docker-compose-ile-offline-demo) uygulanmalıdır.

## 11. Yapay zekâ kullanım şeffaflığı

Geliştirme, teknik inceleme ve dokümantasyon (Instant) sırasında yapay zekâ desteğinden yararlanılmıştır. Teknik değerlendirme koşulu doğrultusunda projeye ilişkin gerçek AI promptları ve konuşma geçmişinin teslimde `ai-logs/` dizini altında Herkese Açık Link olarak ayrıca paylaşılmıştır. 
