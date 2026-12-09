# AmbiDeploy সেটআপ গাইড (বাংলা)

এই গাইডে একটি নতুন VPS-এ AmbiDeploy ইনস্টল করা থেকে প্রথম অ্যাপ চালু করা পর্যন্ত পুরো প্রক্রিয়া ধাপে ধাপে দেওয়া আছে। বিস্তারিত ইংরেজি গাইড: [INSTALL.md](../INSTALL.md)।

---

## ১. যা লাগবে

| বিষয় | প্রয়োজন |
|---|---|
| অপারেটিং সিস্টেম | Ubuntu 22.04, Ubuntu 24.04 অথবা Debian 12 |
| CPU | amd64 অথবা arm64 |
| RAM | কমপক্ষে ৫১২ MB (সার্ভারে বিল্ড করতে চাইলে ১ GB বা বেশি) |
| ডিস্ক | কমপক্ষে ৩ GB খালি জায়গা, `--lite` দিলে ২ GB (৫ GB বা বেশি হলে ভালো) |
| অ্যাক্সেস | `root` অথবা `sudo` |
| পোর্ট | 80, 443 এবং 8443 খালি থাকতে হবে |

Docker আগে থেকে ইনস্টল করা লাগবে না, ইনস্টলার নিজেই করে নেবে। সার্ভারে Rust বা কোনো কম্পাইলারও লাগবে না।

> সার্ভারে আগে থেকে Nginx, Apache বা অন্য কোনো ওয়েব সার্ভার 80/443 পোর্টে চললে ইনস্টলার থেমে যাবে। এটি নিজে থেকে কোনো সার্ভিস বন্ধ করে না।

---

## ২. ফায়ারওয়াল খুলুন

আপনার হোস্টিং প্রোভাইডারের (DigitalOcean, Hetzner, AWS ইত্যাদি) ফায়ারওয়াল বা সিকিউরিটি গ্রুপে এই TCP পোর্টগুলো খুলে দিন:

- **80**: HTTP এবং SSL সার্টিফিকেট যাচাই
- **443**: HTTPS
- **8443**: ড্যাশবোর্ড

ইনস্টলার নিজে ফায়ারওয়াল পরিবর্তন করে না।

---

## ৩. সার্ভারে লগইন করুন

```bash
ssh root@আপনার_সার্ভারের_IP
```

---

## ৪. ইনস্টল করুন

এই একটি কমান্ড চালান:

```bash
curl -fsSL https://raw.githubusercontent.com/imrancse94/AmbiDeploy/main/install.sh | sudo sh
```

এই স্ক্রিপ্ট ([install.sh](../install.sh)) শুধু সর্বশেষ রিলিজের বাইনারি ডাউনলোড করে, checksum মিলিয়ে দেখে এবং `ambideploy install --install-docker` চালায়। ইনস্টলের সব কাজ Rust বাইনারিই করে।

অপশন দিতে চাইলে `sh -s --`-এর পরে দিন, আর নির্দিষ্ট ভার্সন চাইলে `AMBIDEPLOY_VERSION` দিন:

```bash
curl -fsSL https://raw.githubusercontent.com/imrancse94/AmbiDeploy/main/install.sh | sudo sh -s -- --domain deploy.example.com
curl -fsSL https://raw.githubusercontent.com/imrancse94/AmbiDeploy/main/install.sh | sudo AMBIDEPLOY_VERSION=v0.2.3 sh
```

স্ক্রিপ্ট ছাড়া একই কাজ:

```bash
cd "$(mktemp -d)" && A=$(dpkg --print-architecture) U=https://github.com/imrancse94/AmbiDeploy/releases/download/v0.2.3; curl -fsSLO $U/ambideploy-linux-$A.tar.gz -fsSLO $U/checksums.sha256 && sha256sum --ignore-missing -c checksums.sha256 && tar xzf ambideploy-linux-$A.tar.gz && sudo ./ambideploy install --install-docker
```

একই কাজ ধাপে ধাপে:

```bash
cd "$(mktemp -d)"
A=$(dpkg --print-architecture)          # amd64 অথবা arm64
U=https://github.com/imrancse94/AmbiDeploy/releases/download/v0.2.3
curl -fsSLO "$U/ambideploy-linux-$A.tar.gz"
curl -fsSLO "$U/checksums.sha256"
sha256sum --ignore-missing -c checksums.sha256   # ফাইল ঠিক আছে কিনা যাচাই
tar xzf "ambideploy-linux-$A.tar.gz"
sudo ./ambideploy install --install-docker
```

### ইনস্টলার যা করে

1. সিস্টেম, RAM, ডিস্ক ও পোর্ট পরীক্ষা করে।
2. Docker, Docker Compose, Buildx এবং Git না থাকলে Docker-এর অফিসিয়াল রিপোজিটরি থেকে ইনস্টল করে।
3. `/opt/ambideploy` ফোল্ডার, আলাদা সিস্টেম ইউজার এবং এনক্রিপশন কী তৈরি করে।
4. তিনটি সার্ভিস চালু করে: `ambideploy-worker` (Docker চালায়), `ambideploy-core` (ড্যাশবোর্ড ও API) এবং `ambideploy-proxy` (Pingora রিভার্স প্রক্সি)।
5. `admin` অ্যাকাউন্ট তৈরি করে এবং লগইনের তথ্য দেখায়।

ইনস্টলার আবার চালালে আগের ডেটা, কনফিগারেশন ও কী অক্ষত থাকে।

### দরকারি অপশন

| অপশন | কাজ |
|---|---|
| `--lite` | ছোট সার্ভারের জন্য: শুধু Docker Engine ইনস্টল করে (Buildx, Compose, Git ছাড়া)। শুধু রেডিমেড ইমেজ ডিপ্লয় করা যাবে। নিচে [ছোট সার্ভার](#৪ক-ছোট-সার্ভারে-৫১২-mb১-gb-ram) দেখুন |
| `--domain deploy.example.com` | ড্যাশবোর্ড এই ডোমেইনে, স্বয়ংক্রিয় SSL সহ |
| `--remote-port 9000` | ড্যাশবোর্ডের পোর্ট 8443-এর বদলে অন্যটি |
| `--local-only` | ড্যাশবোর্ড শুধু সার্ভারের ভেতর থেকে (SSH টানেল দিয়ে) খোলা যাবে |
| `--http-port` / `--https-port` | প্রক্সির পোর্ট বদলানো |
| `--dry-run` | কিছু না বদলে শুধু দেখায় কী কী করবে |

### ৪ক. ছোট সার্ভারে (৫১২ MB–১ GB RAM)

```bash
curl -fsSL https://raw.githubusercontent.com/imrancse94/AmbiDeploy/main/install.sh | sudo sh -s -- --lite
```

কোনো অ্যাপ ছাড়া, অলস অবস্থায় মাপা মেমরি (Ubuntu 24.04 arm64 VM, ২০২৬-১২-০৯):

| প্রসেস | মেমরি |
|---|---|
| AmbiDeploy (core + worker + proxy) | প্রায় ৪৫ MB |
| Docker (`dockerd` + `containerd`) | ১১৫–১৩৫ MB |

ডিস্কে AmbiDeploy নেয় ৩০ MB, আর Docker প্যাকেজ `--lite`-এ প্রায় ২৩০ MB (সাধারণ ইনস্টলে প্রায় ৩৫৫ MB)। `--lite` ডিস্ক বাঁচায়, মেমরি নয়: Docker দুই ক্ষেত্রেই সমান মেমরি নেয়।

ছোট সার্ভারে যা করবেন:

- সার্ভারে বিল্ড না করে GitHub Actions-এ ইমেজ বানিয়ে GHCR-এ রাখুন, তারপর **Docker image** সোর্স দিয়ে ডিপ্লয় করুন। বিল্ড করতে অনেক বেশি মেমরি লাগে। `--lite` দিলে Git, Dockerfile ও Compose অ্যাপ বিল্ড হবে না।
- প্রতিটি অ্যাপে memory limit দিন, যাতে একটি অ্যাপ পুরো সার্ভারের মেমরি শেষ না করে।
- ১ GB-এর কম RAM হলে swap যোগ করুন (ইনস্টলার নিজে করে না):

```bash
sudo fallocate -l 1G /swapfile && sudo chmod 600 /swapfile
sudo mkswap /swapfile && sudo swapon /swapfile
echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
```

প্রতিটি কন্টেইনারের লগ সর্বোচ্চ ৩০ MB রাখা হয়, আর শুধু শেষ ৫টি বিল্ডের ইমেজ রাখা হয়।

> বাস্তব ৫১২ MB সার্ভারে এখনো পরীক্ষা করা হয়নি। উপরের মাপ বড় VM থেকে নেওয়া।

---

## ৫. লগইনের তথ্য সংরক্ষণ করুন

ইনস্টল শেষে এরকম দেখাবে:

```text
  Dashboard:  https://203.0.113.10:8443
  Certificate SHA-256: 3f0a…

  Username:  admin
  Password:  (র‍্যান্ডম পাসওয়ার্ড)
```

**পাসওয়ার্ড শুধু একবারই দেখানো হয়, তাই এখনই কোথাও সেভ করে রাখুন।**

---

## ৬. ড্যাশবোর্ডে প্রবেশ করুন

1. ব্রাউজারে `https://আপনার_সার্ভারের_IP:8443` খুলুন।
2. সার্টিফিকেটটি সার্ভারের নিজের তৈরি, তাই ব্রাউজার সতর্কবার্তা দেখাবে। ব্রাউজারের সার্টিফিকেট তথ্যে SHA-256 দেখে টার্মিনালের সাথে মিলিয়ে নিন, তারপর এগিয়ে যান।
3. `admin` এবং পাসওয়ার্ড দিয়ে লগইন করুন।
4. **Account** পেজে গিয়ে পাসওয়ার্ড বদলান।
5. একই পেজে **two-factor authentication (2FA)** চালু করুন: Authenticator অ্যাপে QR কোড স্ক্যান করুন, কোড দিন এবং রিকভারি কোডগুলো নিরাপদে রাখুন।

---

## ৬ক. কোথায় ইনস্টল করলে কীভাবে অ্যাক্সেস করবেন

| কোথায় ইনস্টল | ইনস্টলের পদ্ধতি | ড্যাশবোর্ড ঠিকানা |
|---|---|---|
| VPS (সাধারণ) | `ambideploy install` | `https://সার্ভারের_IP:8443` |
| VPS, `--domain` দিয়ে | `ambideploy install --domain ...` | `https://deploy.example.com` (এবং `:8443`) |
| VPS, `--local-only` দিয়ে | `ambideploy install --local-only` | SSH টানেল দিয়ে `http://127.0.0.1:8000` |
| Linux সার্ভারে Docker Compose | `docker compose up -d` | সার্ভারে `http://127.0.0.1:8000`, বাইরে থেকে SSH টানেল |
| সাধারণ `ubuntu` Docker কন্টেইনারের ভেতরে | **কাজ করবে না** | নিচে দেখুন |
| নিজের Mac-এ পরীক্ষার জন্য (OrbStack Ubuntu VM) | VM-এর ভেতরে `ambideploy install` | `https://VM_নাম.orb.local:8443` |

### ১. VPS-এ সাধারণ ইনস্টল

ইনস্টলার যে ঠিকানা দেখায় সেটিই: `https://সার্ভারের_IP:8443`। প্রোভাইডারের ফায়ারওয়ালে 8443 খোলা থাকতে হবে। প্রথমবার ব্রাউজার সতর্কবার্তা দেবে, কারণ সার্টিফিকেট সার্ভারের নিজের তৈরি (উপরের ধাপ দেখুন)।

### ২. VPS-এ ডোমেইন দিয়ে (`--domain`)

```bash
sudo ./ambideploy install --install-docker --domain deploy.example.com
```

ডোমেইনের A রেকর্ড সার্ভারের IP-তে পয়েন্ট করা থাকতে হবে এবং পোর্ট 80/443 খোলা থাকতে হবে। তখন `https://deploy.example.com` ঠিকানায় Let's Encrypt সার্টিফিকেটসহ ড্যাশবোর্ড খুলবে, ব্রাউজার কোনো সতর্কবার্তা দেবে না। `https://সার্ভারের_IP:8443`-ও চালু থাকে।

> বাস্তব Let's Encrypt থেকে সার্টিফিকেট নেওয়া এখনো পরীক্ষিত নয়। সার্টিফিকেট না এলে `:8443` ঠিকানা ব্যবহার করুন।

### ৩. VPS-এ শুধু SSH টানেল দিয়ে (`--local-only`)

ড্যাশবোর্ড বাইরে থেকে একদম দেখা যায় না, তাই এটি সবচেয়ে নিরাপদ। নিজের কম্পিউটারে চালান:

```bash
ssh -L 8000:127.0.0.1:8000 root@সার্ভারের_IP
```

টার্মিনাল খোলা রেখে ব্রাউজারে `http://127.0.0.1:8000` খুলুন।

### ৪. Docker Compose দিয়ে (Linux সার্ভারে)

এটি AmbiDeploy-কে কন্টেইনারে চালানোর সমর্থিত পদ্ধতি। Linux সার্ভারে Docker Engine এবং Compose v2.23 বা নতুন ভার্সন লাগবে।

```bash
mkdir ambideploy && cd ambideploy
curl -fsSLO https://raw.githubusercontent.com/imrancse94/AmbiDeploy/v0.2.3/compose.yml
docker compose up -d
docker compose exec core ambideploy setup-token
```

শেষ কমান্ডটি এরকম একটি লিংক দেয় (১ ঘণ্টা কার্যকর, একবারই ব্যবহার করা যায়):

```text
http://127.0.0.1:8000/setup?token=...
```

এই লিংকে গিয়ে নিজের administrator অ্যাকাউন্ট তৈরি করুন। Compose-এ `admin` অ্যাকাউন্ট নিজে থেকে তৈরি হয় না।

**অ্যাক্সেস:** Compose ইনস্টলে ড্যাশবোর্ড শুধু সার্ভারের `127.0.0.1:8000`-এ থাকে, `:8443` নেই। অন্য কম্পিউটার থেকে খুলতে SSH টানেল লাগবে:

```bash
ssh -L 8000:127.0.0.1:8000 root@সার্ভারের_IP
```

তারপর নিজের ব্রাউজারে সেটআপ লিংকটি অথবা `http://127.0.0.1:8000` খুলুন। অ্যাপগুলো Pingora প্রক্সির মাধ্যমে সার্ভারের 80/443 পোর্টে পাওয়া যায়।

Compose-এ অ্যাপ সংক্রান্ত কমান্ড:

```bash
docker compose ps                                   # সার্ভিসের অবস্থা
docker compose logs -f core                         # লগ
docker compose exec core ambideploy user reset-password <নাম>
docker compose down                                 # বন্ধ (ডেটা থাকে)
```

> **`docker compose down -v` চালাবেন না।** এতে ডেটাবেস ও এনক্রিপশন কী মুছে যায়।

### ৫. সাধারণ `ubuntu` Docker কন্টেইনারের ভেতরে কেন হবে না

`docker run -it ubuntu` দিয়ে একটি কন্টেইনার খুলে তার ভেতরে `ambideploy install` চালালে ইনস্টলার এই বার্তা দিয়ে থেমে যাবে:

```text
systemd is required for the native installation
```

কারণ:

- সাধারণ Docker কন্টেইনারে systemd চলে না, অথচ নেটিভ ইনস্টল তিনটি systemd সার্ভিস চালায়।
- AmbiDeploy নিজেই অ্যাপের জন্য Docker কন্টেইনার তৈরি করে। কন্টেইনারের ভেতর থেকে তা করতে হলে Docker-in-Docker বা হোস্টের Docker সকেট লাগে। এটি জটিল এবং পরীক্ষিত নয়।

এর বদলে:

- **কন্টেইনারে চালাতে চাইলে** উপরের Docker Compose পদ্ধতি ব্যবহার করুন। এটি তিনটি আলাদা কন্টেইনার চালায় এবং শুধু worker-ই Docker সকেট পায়।
- **পরীক্ষার জন্য আলাদা Ubuntu চাইলে** কন্টেইনারের বদলে একটি VM ব্যবহার করুন (নিচে দেখুন)। VM-এ systemd থাকে।

### ৬. নিজের Mac-এ পরীক্ষা (OrbStack Ubuntu VM)

Docker Compose ইনস্টলের জন্য Linux হোস্ট লাগে, তাই Mac-এ পরীক্ষা করতে একটি Ubuntu VM ব্যবহার করুন। AmbiDeploy-এর রিলিজ এভাবেই পরীক্ষা করা হয়েছে।

```bash
orb create ubuntu:noble ambitest      # VM তৈরি
orb -m ambitest                        # VM-এর ভেতরে শেল
```

VM-এর ভেতরে [ধাপ ৪](#৪-ইনস্টল-করুন)-এর ইনস্টল কমান্ড চালান। তারপর Mac-এর ব্রাউজারে খুলুন:

```text
https://ambitest.orb.local:8443
```

OrbStack প্রতিটি VM-কে `<নাম>.orb.local` নাম দেয়। এই VM বাইরের ইন্টারনেট থেকে দেখা যায় না, তাই এখানে Let's Encrypt সার্টিফিকেট পাওয়া যাবে না।

পরীক্ষা শেষে VM মুছে ফেলুন:

```bash
orb delete -f ambitest
```

---

## ৭. প্রথম অ্যাপ ডিপ্লয় করুন

### ক. প্রজেক্ট তৈরি

**Projects → New project**। একটি নাম দিন। প্রতিটি প্রজেক্টের নিজস্ব প্রাইভেট Docker নেটওয়ার্ক থাকে।

### খ. অ্যাপ্লিকেশন তৈরি

**Applications → New application**। সোর্স বেছে নিন:

| সোর্স | কখন ব্যবহার করবেন |
|---|---|
| Docker image | Docker Hub, GHCR বা অন্য রেজিস্ট্রির রেডিমেড ইমেজ (যেমন `nginx:1.27`)। ছোট সার্ভারের জন্য সবচেয়ে ভালো |
| Git repository | Dockerfile আছে এমন রিপোজিটরি, সার্ভারেই বিল্ড হবে |
| Dockerfile | ড্যাশবোর্ডে পেস্ট করা ছোট Dockerfile |
| Docker Compose | একাধিক সার্ভিস একসাথে |

অ্যাপ যে পোর্টে চলে সেটি (যেমন `3000`) এবং প্রয়োজনে health check path (যেমন `/health`) দিন।

> সোর্স একবার বেছে নিলে পরে আর বদলানো যায় না।

### গ. প্রাইভেট ইমেজ বা রিপোজিটরি

- প্রাইভেট ইমেজের জন্য: **Registries → Add registry login**। GHCR-এর জন্য সার্ভার `ghcr.io` এবং `read:packages` অনুমতিসহ টোকেন।
- প্রাইভেট Git রিপোজিটরির জন্য: **Registries → Add Git credential**। অ্যাক্সেস টোকেন অথবা SSH ডিপ্লয় কী।

তারপর অ্যাপের সেটিংসে সেই ক্রেডেনশিয়াল বেছে নিন। পাসওয়ার্ড এনক্রিপ্ট করে রাখা হয় এবং আর কখনো দেখানো হয় না।

### ঘ. Environment variables

অ্যাপের পেজে environment variables যোগ করুন। পাসওয়ার্ড বা API key এখানেই রাখুন, build argument-এ নয়।

### ঙ. ডিপ্লয়

**Deploy** চাপুন। ডিপ্লয়মেন্ট পেজে প্রতিটি ধাপ এবং লাইভ লগ দেখা যাবে। নতুন কন্টেইনার health check পাস করলে তবেই ট্রাফিক সেখানে যায়, আর পুরনো কন্টেইনার পরে বন্ধ হয়। ব্যর্থ হলে আগের ভার্সনই চলতে থাকে।

বিস্তারিত: [docs/deploying.md](deploying.md)।

---

## ৮. ডোমেইন ও HTTPS

1. আপনার ডোমেইনের DNS-এ একটি **A রেকর্ড** সার্ভারের IP-তে পয়েন্ট করুন (যেমন `app.example.com → 203.0.113.10`)।
2. অ্যাপের পেজে ডোমেইনটি যোগ করুন। **HTTPS** ডিফল্টভাবে চালু থাকে।
3. চাইলে **Redirect to HTTPS** চালু করুন।

পোর্ট 80 ইন্টারনেট থেকে খোলা থাকলে Let's Encrypt থেকে স্বয়ংক্রিয়ভাবে সার্টিফিকেট নেওয়া হয় এবং মেয়াদ শেষের আগে রিনিউ হয়।

- **Wildcard ডোমেইন** (`*.example.com`): **SSL Certificates → ACME settings**-এ `Zone:Read` ও `DNS:Edit` অনুমতিসহ Cloudflare API টোকেন দিন।
- **নিজের সার্টিফিকেট**: একই পেজে PEM চেইন ও কী আপলোড করুন।

> **সতর্কতা:** বাস্তব Let's Encrypt থেকে স্বয়ংক্রিয় সার্টিফিকেট নেওয়া এখনো পরীক্ষা করা হয়নি। আপলোড করা সার্টিফিকেট পুরোপুরি পরীক্ষিত।

---

## ৯. ডেটাবেস ও ব্যাকআপ

- **Databases → New database**: MySQL, MariaDB, PostgreSQL, Redis, Valkey অথবা MongoDB। পাসওয়ার্ড স্বয়ংক্রিয়ভাবে তৈরি হয়। ডেটাবেস প্রাইভেট নেটওয়ার্কে থাকে, পাবলিক পোর্টে খোলা হয় না।
- **Backups** পেজ থেকে ডেটাবেস ও কন্ট্রোল প্লেনের ব্যাকআপ, শিডিউল এবং S3-সামঞ্জস্যপূর্ণ স্টোরেজে অফসাইট কপি সেট করা যায়।
- সার্ভারে সরাসরি কন্ট্রোল প্লেন ব্যাকআপ:

```bash
sudo ambideploy backup
```

> অ্যাপের নিজস্ব volume-এর ব্যাকআপ এখনো নেই। শুধু ম্যানেজড ডেটাবেস এবং কন্ট্রোল প্লেনের ব্যাকআপ হয়।

বিস্তারিত: [docs/databases-and-backups.md](databases-and-backups.md)।

---

## ১০. টিমের সদস্য যোগ করা

**Users** পেজে নতুন অ্যাকাউন্ট তৈরি করুন। তারপর **Projects → Members**-এ তাদের প্রজেক্টে যোগ করুন।

| রোল | যা করতে পারে |
|---|---|
| Administrator | সবকিছু |
| Developer | যুক্ত প্রজেক্টে পরিবর্তন ও ডিপ্লয় |
| Viewer | যুক্ত প্রজেক্ট শুধু দেখা |

---

## ১১. দৈনন্দিন কমান্ড

| কাজ | কমান্ড |
|---|---|
| অবস্থা দেখা | `sudo ambideploy status` |
| সমস্যা খোঁজা | `sudo ambideploy doctor` |
| লগ দেখা | `sudo ambideploy logs core` (অথবা `worker`, `proxy`) |
| রিস্টার্ট (অ্যাপ চলতে থাকে) | `sudo ambideploy restart` |
| পাসওয়ার্ড ভুলে গেলে | `sudo ambideploy user reset-password admin` |
| 2FA ডিভাইস হারালে | `sudo ambideploy user disable-2fa admin` |
| ভার্সন দেখা | `ambideploy version` |

কনফিগারেশন ফাইল: `/opt/ambideploy/config/ambideploy.toml`। পরিবর্তনের পর `sudo ambideploy restart` চালান।

---

## ১২. আপডেট ও রোলব্যাক

```bash
sudo ambideploy update --dry-run   # নতুন রিলিজ ডাউনলোড ও যাচাই, কিছু বদলায় না
sudo ambideploy update             # ইনস্টল
sudo ambideploy rollback           # সমস্যা হলে আগের ভার্সনে ফেরা
```

আপডেট শুধু সাইন করা রিলিজ ইনস্টল করে। শুরুর আগে কন্ট্রোল প্লেনের ব্যাকআপ নেয়, নতুন ভার্সন ঠিকমতো না চললে নিজে থেকেই আগের ভার্সনে ফিরে যায়। অ্যাপের কন্টেইনার পুরো সময় চলতে থাকে।

### ড্যাশবোর্ড থেকে আপডেট

AmbiDeploy দিনে দুবার GitHub-এ নতুন রিলিজ খোঁজে। নতুন ভার্সন এলে administrator-রা প্রতিটি পেজের উপরে একটি নোটিস দেখবেন।

- **Updates** পেজে **Update to vX now** চাপলে ওপরের মতো একই নিরাপদ আপডেট চলে। ড্যাশবোর্ড প্রায় এক মিনিট বন্ধ থাকে, অ্যাপ চলতে থাকে।
- **Automatic updates** চালু করলে নতুন রিলিজ পাওয়া মাত্র নিজে থেকে ইনস্টল হয় (ডিফল্টভাবে বন্ধ)। কোনো রিলিজ ইনস্টলে ব্যর্থ হলে সেটি আর নিজে থেকে চেষ্টা করা হয় না।
- **Check now** দিয়ে সাথে সাথে খোঁজা যায়। শেষ আপডেটের ফলাফলও এখানে দেখা যায়।

v0.2.2-এর আগে ইনস্টল করা সার্ভারে, কমান্ড দিয়ে আপডেট করার পর একবার চালান:

```bash
sudo ambideploy update --refresh-units
```

Docker Compose ইনস্টলে নোটিস দেখাবে, কিন্তু আপডেট করতে হবে `AMBIDEPLOY_IMAGE` বদলে।

---

## ১৩. আনইনস্টল

```bash
sudo ambideploy uninstall --dry-run   # কী মুছবে আগে দেখে নিন
sudo ambideploy uninstall
```

এটি শুধু সার্ভিস ও বাইনারি সরায়। অ্যাপের কন্টেইনার, volume, ডেটাবেস, এনক্রিপশন কী ও ব্যাকআপ থেকে যায়, ফলে পরে আবার `install` করলে সব ফিরে আসে।

সব মুছতে চাইলে (ফেরত আনা যাবে না):

| অপশন | যা মোছে |
|---|---|
| `--remove-containers` | অ্যাপের কন্টেইনার ও নেটওয়ার্ক |
| `--remove-volumes` | অ্যাপ ও ডেটাবেসের volume |
| `--purge` | কন্ট্রোল প্লেনের ডেটা, কী, সার্টিফিকেট, কনফিগ |
| `--purge-backups` | `--purge`-এর সাথে ব্যাকআপও |

---

## ১৪. সমস্যা ও সমাধান

| সমস্যা | কী দেখবেন |
|---|---|
| ইনস্টলার পোর্ট চেকে থেমে যায় | অন্য কোনো সার্ভিস 80/443/8000/8443 ব্যবহার করছে। সেটি বন্ধ করুন অথবা `--http-port`, `--https-port`, `--remote-port` দিন |
| ইনস্টলার ডিস্ক বা RAM-এ থেমে যায় | কমপক্ষে ৫১২ MB RAM এবং ৩ GB খালি ডিস্ক লাগবে (`--lite` দিলে ২ GB) |
| ড্যাশবোর্ড খোলে না | প্রোভাইডারের ফায়ারওয়ালে 8443 খোলা আছে কিনা দেখুন, তারপর `sudo ambideploy status` |
| ডোমেইনে 404 | ডোমেইন কোনো অ্যাপে যুক্ত নেই, অথবা ডিপ্লয় সফল হয়নি |
| ডোমেইনে 503 | অ্যাপের সব কন্টেইনার health check-এ ব্যর্থ। পোর্ট ও health check path ঠিক আছে কিনা দেখুন |
| HTTPS কাজ করে না | DNS সার্ভারের IP-তে পয়েন্ট করা আছে কিনা এবং পোর্ট 80 ইন্টারনেট থেকে খোলা কিনা দেখুন |
| ডিপ্লয় `HEALTH_CHECK` ধাপে ব্যর্থ | ভুল পোর্ট বা health check path। ডিপ্লয়মেন্ট পেজের লগ দেখুন |

---

## ১৫. আরও তথ্য

- দ্বিতীয় সার্ভার যুক্ত করা (রিমোট এজেন্ট): [docs/agents.md](agents.md)। দুটি বাস্তব সার্ভারে এখনো পরীক্ষা করা হয়নি।
- Docker Compose দিয়ে ইনস্টল: [INSTALL.md](../INSTALL.md#docker-compose-installation)
- রিভার্স প্রক্সি: [docs/proxy.md](proxy.md)
- নোটিফিকেশন: [docs/notifications.md](notifications.md)
- নিরাপত্তা: [SECURITY.md](../SECURITY.md)
