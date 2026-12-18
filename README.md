# PMYS Politika yönetimi

Politikaları, istemci ve kullanıcı atamalarını, LDAP dizinini ve yerel yönetici parolalarının yaşam döngüsünü yönetir.

[PMYS 0.1.8](https://github.com/ozgurentegrasyon-pmys/pmys/tree/v0.1.8) · [Docker Hub](https://hub.docker.com/r/cserma/pmys-policy/tags?name=0.1.8)

Katalogdaki her politika türünün ajan desteği ayrı gösterilir. Yalnızca desteklenen politikalar yeni atanabilir. Önceki sürümlerden gelen destek dışı atamalar görüntülenebilir ve kaldırılabilir. Ajanın desteklediği türler [politika listesinde](policy/supported.json) yer alır.

## Docker ile kullanım

Modül PMYS ağ geçidi üzerinden çalışır. Oturum açma, ajan kaydı ve modüllerin birlikte başlatılması için [PMYS kurulum yönergesini](https://github.com/ozgurentegrasyon-pmys/pmys) izleyin.

Bu depo kendi başına Docker imajına dönüştürülebilir. Depo kökünde çalıştırın.

```sh
docker build -t pmys-policy:local .
```

Servis 8000 numaralı bağlantı noktasını kullanır. PostgreSQL ve dizin işlemleri için LDAP gerekir. Üretim yapılandırmasında `SECRET_KEY`, `PMYS_INTERNAL_TOKEN` ve `DATABASE_URL` değerlerini kurulum ortamından sağlayın. Modülün HTTP arabirimini PMYS ağ geçidinin özel ağında tutun.

## Lisans

PMYS uygulama kodu GNU Genel Kamu Lisansı sürüm 3 kapsamındadır. Tam metin [LICENSE](LICENSE) dosyasındadır.
