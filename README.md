# Evaluasi Keamanan Sistem Log-Audit Berbasis Kriptografi: Integrasi SHA-256 Hash Chain, HMAC-SHA256, Merkle Tree, dan Tanda Tangan Digital Ed25519

**Studi Kasus Pencatatan Transaksi Simpan-Pinjam Koperasi Mahasiswa**
Mata Kuliah Keamanan dan Integritas Data, Semester Gasal 2026/2027
Program Studi S-1 Sains Data, Fakultas Matematika dan Ilmu Pengetahuan Alam, Universitas Negeri Surabaya

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![Hash](https://img.shields.io/badge/Hash-SHA--256-informational)
![MAC](https://img.shields.io/badge/MAC-HMAC--SHA256-informational)
![Signature](https://img.shields.io/badge/Signature-Ed25519-success)

| Keterangan         | Isi                                                                     |
| ------------------ | ----------------------------------------------------------------------- |
| Kelompok           | 2                                                                       |
| Dosen Pengampu     | Hasanuddin Al-Habib, M.Si.; Sabrina Amelialevi, S.Kom., M.Kom.          |
| Berkas utama       | `Proyek_KID_KEL2_Audit_log.ipynb`                                       |
| Bahasa dan pustaka | Python 3.10+, `hashlib`, `hmac`, `cryptography`, `pandas`, `matplotlib` |

**Anggota kelompok**

| Nama                  | NIM         |
| --------------------- | ----------- |
| Maydian Ratu Valencia | 25031554121 |
| Faris Riky Pratama    | 25031554176 |
| Dalilah Putri Rahma   | 25031554239 |
| Puput Eka Septiarini  | 22031554054 |

---

## 1. Pendahuluan

### 1.1 Latar Belakang

Pencatatan transaksi keuangan dalam berkas log digital mempermudah penyimpanan dan pemeriksaan data. Namun, pendekatan tersebut mengandung risiko keamanan yang serius apabila pihak yang memiliki akses tulis dapat mengubah isi catatan tanpa meninggalkan jejak. Pada koperasi mahasiswa, transaksi simpan-pinjam diaudit secara eksternal pada akhir periode. Auditor harus memperoleh keyakinan bahwa tidak ada baris yang diubah, dihapus, disisipkan, atau ditukar urutannya setelah dicatat, serta bahwa log benar-benar diterbitkan oleh bendahara yang sah. Berkas log konvensional tidak memberikan jaminan tersebut.

Proyek ini membangun sebuah sistem log-audit berbasis Python yang menggabungkan empat primitif kriptografi secara berlapis. Setiap primitif menjaga properti keamanan yang berbeda.

| Primitif            | Jenis kunci | Properti yang dijaga                                     | Peran dalam sistem                                        |
| ------------------- | ----------- | -------------------------------------------------------- | --------------------------------------------------------- |
| Hash chain SHA-256  | Tanpa kunci | Integritas dan urutan                                    | Setiap entri menyimpan hash entri sebelumnya              |
| Merkle tree SHA-256 | Tanpa kunci | Integritas dan lokalisasi                                | Membentuk root per batch dan bukti per entri              |
| HMAC-SHA256         | Simetris    | Integritas dan autentikasi antarpihak yang berbagi kunci | Tag autentikasi pada setiap entri                         |
| Ed25519             | Asimetris   | Autentikasi dan nirsangkal                               | Tanda tangan bendahara pada root Merkle setiap checkpoint |

Arsitektur ini memisahkan kunci privat penerbit dari kunci publik verifikator. Dengan demikian, auditor eksternal dapat memverifikasi log secara independen tanpa memegang kunci rahasia milik penerbit.

### 1.2 Rumusan Masalah

1. Bagaimana merancang dan mengimplementasikan sistem log-audit keuangan berbasis SHA-256 Hash Chain, HMAC-SHA256, Merkle Tree, dan tanda tangan digital Ed25519 untuk menjaga integritas, urutan pencatatan, serta autentikasi penerbit log?
2. Bagaimana tingkat ketahanan masing-masing mekanisme verifikasi terhadap tujuh skenario serangan berdasarkan kemampuan penyerang?
3. Bagaimana kinerja sistem ditinjau dari waktu verifikasi, akurasi lokalisasi kesalahan, dan overhead penyimpanan, serta apa rekomendasi mitigasi atas kelemahannya?

### 1.3 Landasan Konseptual Singkat

- **Integritas, autentikasi, dan kerahasiaan.** Fokus sistem berada pada integritas data dan autentikasi penerbit. Log disimpan sebagai teks terbuka (_plaintext_) agar dapat diperiksa auditor. Kerahasiaan difokuskan pada kunci operasional, yaitu kunci HMAC dan kunci privat tanda tangan.
- **Serialisasi kanonik.** Seluruh pihak harus menghitung byte masukan yang identik untuk setiap entri. Oleh karena itu, isi entri (`id`, `timestamp`, `data`) diserialisasi dengan JSON deterministik (`sort_keys=True`, pemisah `(",", ":")`).
- **Hash chain.** Hash entri ke-_i_ dihitung sebagai `H_i = SHA256(M_i ‖ H_{i-1})`, sehingga perubahan pada satu entri merusak konsistensi seluruh rantai setelahnya.
- **HMAC-SHA256.** `HMAC(K, m) = H((K' ⊕ opad) ‖ H((K' ⊕ ipad) ‖ m))`. Tag hanya dapat dibuat dan diverifikasi oleh pemegang kunci yang sama.
- **Merkle tree.** `H_parent = SHA256(H_left ‖ H_right)`. Struktur ini memungkinkan bukti keanggotaan satu entri dengan kompleksitas O(log N).
- **Tanda tangan digital.** `S = Sign(SK, M)` dan `Valid = Verify(PK, M, S)`. Kunci publik dapat dibagikan tanpa memberi kemampuan memalsukan tanda tangan.

---

## 2. Tujuan

1. Merancang dan mengimplementasikan sistem log-audit keuangan berbasis Python dengan menerapkan SHA-256 Hash Chain, HMAC-SHA256, Merkle Tree, dan tanda tangan digital Ed25519 untuk menjaga integritas, urutan pencatatan, serta autentikasi penerbit log.
2. Mengevaluasi tingkat ketahanan dan efektivitas masing-masing mekanisme verifikasi (Hash Chain, HMAC-SHA256, dan Ed25519) melalui pengujian tujuh skenario serangan manipulasi log.
3. Menganalisis kinerja sistem berdasarkan waktu verifikasi, akurasi lokalisasi kesalahan, dan overhead penyimpanan, serta merumuskan rekomendasi mitigasi untuk mengatasi keterbatasan sistem.

**Ruang lingkup.** Studi kasus yang digunakan adalah pencatatan transaksi simpan-pinjam koperasi mahasiswa. Data bersifat sintetis dan dibangkitkan dengan skrip Python. Setiap entri memuat `id`, `timestamp`, dan `data` transaksi (identitas anggota, jenis transaksi, dan jumlah). Seluruh proses, mulai dari pembangkitan data hingga evaluasi, dilakukan dalam lingkungan notebook Python.

---

## 3. Referensi

Al-Zaben, N., Al-Khasawneh, M. A., & Al-Shatnawi, A. (2023). A secure tamper-evident audit logging framework using cryptographic hash chains and Merkle trees. _Journal of Information Security and Applications, 73_, Article 103425. https://doi.org/10.1016/j.jisa.2023.103425

Chen, L., & Wu, J. (2022). Hybrid authentication architecture combining HMAC-SHA256 and EdDSA for real-time transaction logging. _Journal of Cryptographic Engineering, 12_(2), 189–201. https://doi.org/10.1007/s13389-022-00287-4

Josefsson, S., & Liusvaara, I. (2017). _Edwards-Curve Digital Signature Algorithm (EdDSA)_ (RFC 8032). Internet Research Task Force. https://doi.org/10.17487/RFC8032

Krawczyk, H., Bellare, M., & Canetti, R. (1997). _HMAC: Keyed-hashing for message authentication_ (RFC 2104). Internet Engineering Task Force. https://doi.org/10.17487/RFC2104

Kurniawan, A., & Pratama, R. (2023). Performance and security analysis of Ed25519 and RSA-PSS digital signatures for resource-constrained audit systems. _International Journal of Network Security, 25_(4), 612–621.

National Institute of Standards and Technology. (2015). _Secure Hash Standard (SHS)_ (FIPS PUB 180-4). U.S. Department of Commerce. https://doi.org/10.6028/NIST.FIPS.180-4

Puthal, D., Mohanty, S. P., & Yanambaka, V. P. (2022). Tamper-proof logging system for financial transactions using chained SHA-256 hashing. _IEEE Transactions on Consumer Electronics, 68_(3), 245–254. https://doi.org/10.1109/TCE.2022.3189102

Rahman, M. M., & Rahman, M. S. (2022). Lightweight log verification scheme based on Merkle tree and probabilistic data structures. _IEEE Access, 10_, 45120–45132. https://doi.org/10.1109/ACCESS.2022.3169841

Sari, D. P., & Nugroho, L. E. (2024). Cryptographic key management best practices for financial audit logs: A review on key rotation and revocation. _Indonesian Journal of Electrical Engineering and Computer Science, 33_(1), 410–420. https://doi.org/10.11591/ijeecs.v33.i1.pp410-420

Zhang, Y., Li, X., & Wang, H. (2024). Efficient integrity auditing and error localization for cloud logs using optimized Merkle hash trees. _Computers & Security, 136_, Article 103568. https://doi.org/10.1016/j.cose.2023.103568

---

## 4. Hasil dan Pembahasan

### 4.1 Rancangan dan Implementasi Sistem

**Alur kerja sistem**

```
Data sintetis ──► Pencatat log ──► Entri {id, timestamp, data, prev_hash, hash, hmac}
                                        │
                                        ▼
                         Pembentukan Merkle tree per batch
                                        │
                                        ▼
        Checkpoint {batch, jumlah, root, waktu} ──► Tanda tangan Ed25519 (kunci privat bendahara)
                                        │
                                        ▼
   Verifikator (V-hash, V-hmac, V-ttd) ──► Laporan VALID / TIDAK VALID + nomor baris bermasalah
```

**Keputusan desain**

| Aspek              | Keputusan                                                                                                                                                                                             |
| ------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Serialisasi        | JSON kanonik dengan `sort_keys=True` dan `separators=(",", ":")`. `prev_hash`, `hash`, dan `hmac` tidak ikut diserialisasi.                                                                           |
| Penautan hash      | `hash = SHA256(serialisasi(entri) ‖ prev_hash)`. Entri pertama menggunakan `prev_hash` berupa 64 karakter `"0"`.                                                                                      |
| HMAC               | `HMAC-SHA256` atas data yang sama dengan `hash_entri`, memakai kunci simetris.                                                                                                                        |
| Daun ganjil Merkle | Daun terakhir digandakan (_duplicate last leaf_) pada setiap tingkat. Daftar kosong menghasilkan SHA-256 dari byte kosong.                                                                            |
| Data checkpoint    | `{batch, jumlah, root, waktu}` dalam JSON kanonik, kemudian ditandatangani. Memuat jumlah entri agar _truncation_ dapat dideteksi.                                                                    |
| Verifikator        | `V-hash` memeriksa rantai. `V-hmac` memeriksa rantai dan tag HMAC. `V-ttd` memeriksa rantai, tanda tangan checkpoint, kecocokan root Merkle, dan jumlah entri. `V-ttd` hanya memerlukan kunci publik. |

**Konfigurasi eksperimen akhir**

| Parameter               | Nilai                                                         |
| ----------------------- | ------------------------------------------------------------- |
| Nomor kelompok          | 2                                                             |
| Seed                    | 2009                                                          |
| Jumlah entri            | 2.000 (melampaui syarat minimal 1.000 baris)                  |
| Ukuran batch Merkle     | 512 (menghasilkan 4 checkpoint: 512, 512, 512, dan 464 entri) |
| Algoritma tanda tangan  | Ed25519 (tanda tangan 64 byte)                                |
| Ukuran pengukuran waktu | 1.000 dan 10.000 entri                                        |
| Mode uji cepat          | Nonaktif                                                      |
| ID konfigurasi          | `810a404f`                                                    |
| Versi Python            | 3.13                                                          |

Log dan checkpoint dibangun dalam sekitar 0,07 detik. Log asli lolos ketiga verifikator, dan bukti Merkle untuk satu entri pada batch 512 entri hanya memerlukan 9 hash saudara.

### 4.2 Cara Menjalankan

```bash
pip install cryptography pandas matplotlib
jupyter notebook Proyek_KID_KEL2_Audit_log.ipynb
```

Jalankan seluruh sel secara berurutan. Pada akhir eksekusi, seluruh keluaran tersimpan dalam folder `hasil_eksperimen/`.

| Berkas                                     | Keterangan                                  |
| ------------------------------------------ | ------------------------------------------- |
| `dataset_transaksi_sintetis.csv`           | Dataset transaksi sintetis                  |
| `log_audit_terproteksi.csv`                | Log beserta `prev_hash`, `hash`, dan `hmac` |
| `checkpoint.json`                          | Checkpoint bertanda tangan                  |
| `public_key_bendahara.pem`                 | Kunci publik untuk auditor                  |
| `hasil_serangan.csv`                       | Matriks deteksi tujuh serangan              |
| `hasil_lokalisasi.csv`                     | Akurasi lokalisasi                          |
| `hasil_waktu_verifikasi.csv`               | Waktu verifikasi                            |
| `hasil_storage_overhead.csv`               | Overhead penyimpanan                        |
| `grafik1_deteksi.png`, `grafik2_waktu.png` | Visualisasi hasil                           |
| `metadata_eksperimen.json`                 | Konfigurasi dan metadata eksperimen         |

### 4.3 Hasil Skenario Serangan

| Kode | Serangan                                                | Kemampuan penyerang          | Ekspektasi                                                           |
| ---- | ------------------------------------------------------- | ---------------------------- | -------------------------------------------------------------------- |
| A1   | Mengubah nilai satu baris (indeks 1000)                 | Akses tulis, tanpa kunci     | Terdeteksi dan lokasi tepat                                          |
| A2   | Menghapus satu baris di tengah                          | Akses tulis, tanpa kunci     | Terdeteksi                                                           |
| A3   | Menyisipkan baris palsu                                 | Akses tulis, tanpa kunci     | Terdeteksi                                                           |
| A4   | Menukar urutan dua baris                                | Akses tulis, tanpa kunci     | Terdeteksi                                                           |
| A5   | Mengubah baris lalu menghitung ulang seluruh hash chain | Paham algoritma, tanpa kunci | Versi hash-saja gagal, HMAC dan tanda tangan berhasil                |
| A6   | Memalsukan entri dengan kunci HMAC bocor                | Memegang kunci HMAC          | HMAC gagal, tanda tangan root tetap melindungi                       |
| A7   | Memotong 170 entri terakhir (_truncation_)              | Akses tulis, tanpa kunci     | Hanya terdeteksi bila checkpoint bertanda tangan memuat jumlah entri |

**Matriks deteksi (hasil aktual)**

| Serangan                  |   V-hash   |   V-hmac   |   V-ttd    |
| ------------------------- | :--------: | :--------: | :--------: |
| A1 ubah nilai             | Terdeteksi | Terdeteksi | Terdeteksi |
| A2 hapus                  | Terdeteksi | Terdeteksi | Terdeteksi |
| A3 sisip                  | Terdeteksi | Terdeteksi | Terdeteksi |
| A4 tukar                  | Terdeteksi | Terdeteksi | Terdeteksi |
| A5 recompute tanpa kunci  | **Lolos**  | Terdeteksi | Terdeteksi |
| A6 recompute + kunci HMAC | **Lolos**  | **Lolos**  | Terdeteksi |
| A7 truncation             | **Lolos**  | **Lolos**  | Terdeteksi |

![Grafik 1. Matriks deteksi](plots/grafik1_deteksi.png)

**Pembahasan**

- **A1–A4.** Seluruh verifikator mendeteksi manipulasi sederhana karena perubahan, penghapusan, penyisipan, maupun pertukaran urutan merusak konsistensi `hash` dan `prev_hash` pada rantai.
- **A5.** Penyerang menghitung ulang `hash` dan `prev_hash` dari titik perubahan hingga akhir, sehingga rantai tampak konsisten. `V-hash` lolos. `V-hmac` mendeteksi karena tag HMAC tidak dapat dihitung ulang tanpa kunci. `V-ttd` mendeteksi karena root Merkle checkpoint tidak lagi cocok dengan tanda tangan.
- **A6.** Penyerang yang memegang kunci HMAC dapat menghitung ulang tag, sehingga `V-hash` dan `V-hmac` lolos. `V-ttd` tetap mendeteksi karena penyerang tidak memiliki kunci privat untuk menandatangani ulang root Merkle.
- **A7.** Pemotongan 170 entri terakhir menghasilkan rantai yang tetap konsisten pada entri yang tersisa. Hanya `V-ttd` yang mendeteksi, yaitu melalui ketidakcocokan jumlah entri (1.830 terhadap 2.000 pada checkpoint bertanda tangan).

### 4.4 Evaluasi Kuantitatif

**a. Akurasi lokalisasi (indeks sasaran 1000)**

| Serangan      | Indeks sasaran | Posisi dilaporkan  | Tepat (±1) |
| ------------- | :------------: | ------------------ | :--------: |
| A1 ubah nilai |      1000      | [1000]             |     Ya     |
| A2 hapus      |      1000      | [1000]             |     Ya     |
| A3 sisip      |      1000      | [1000, 1001]       |     Ya     |
| A4 tukar      |      1000      | [1000, 1001, 1002] |     Ya     |

Seluruh serangan A1–A4 berhasil dilokalisasi. Hal ini dimungkinkan oleh strategi verifikator yang melanjutkan penelusuran dengan `hash` tercatat, sehingga satu kerusakan tidak menandai seluruh entri sesudahnya. Pada A2, Merkle tree juga menunjukkan batch yang terdampak (batch 1 dan seterusnya).

**b. Waktu verifikasi**

| Jumlah entri | Verifikasi penuh (ms) | Bukti Merkle satu entri (ms) | Rasio  |
| :----------: | :-------------------: | :--------------------------: | :----: |
|    1.000     |         10,13         |             0,75             | 13,5×  |
|    10.000    |        109,55         |             0,75             | 145,8× |

![Grafik 2. Waktu verifikasi](plots/grafik2_waktu.png)

Verifikasi penuh (rantai dan tanda tangan) tumbuh secara linear. Kenaikan entri sepuluh kali lipat diikuti kenaikan waktu sekitar 10,8 kali. Sebaliknya, verifikasi satu entri melalui bukti Merkle bersifat praktis konstan terhadap ukuran log karena hanya bergantung pada tinggi pohon per batch (9 hash saudara untuk 512 entri). Auditor dapat mengautentikasi transaksi individual tanpa memproses keseluruhan log. Variasi waktu antarlari tetap ada, sehingga angka ini lebih tepat dibaca sebagai perbandingan orde besaran daripada tolok ukur absolut.

**c. Overhead penyimpanan (2.000 entri)**

| Komponen                              | Total (byte) | Per entri (byte) |
| ------------------------------------- | :----------: | :--------------: |
| Hash rantai                           |    64.000    |      32,00       |
| `prev_hash`                           |    64.000    |      32,00       |
| HMAC                                  |    64.000    |      32,00       |
| Tanda tangan checkpoint (4 × 64 byte) |     256      |       0,13       |

Overhead kriptografis sekitar 96 byte per entri, dan hampir seluruhnya berasal dari tiga nilai 32 byte. Tanda tangan digital pada tingkat batch hampir tidak menambah beban karena hanya 4 tanda tangan untuk 2.000 entri. Perlu dicatat bahwa `prev_hash` secara logis merupakan salinan `hash` entri sebelumnya, sehingga dapat dihemat jika kebutuhan penyimpanan menjadi kendala.

### 4.5 Jawaban Pertanyaan Analisis

**1. Mengapa hash chain saja dapat dikalahkan pada skenario A5?**
Hash chain menggunakan fungsi hash tanpa kunci. Algoritma, format serialisasi, dan aturan penautan bersifat publik, sehingga tidak ada rahasia yang membedakan bendahara dari penyerang. Penyerang cukup mengubah entri ke-_k_, lalu menghitung ulang `hash` dan `prev_hash` dari entri ke-_k_ sampai akhir. Hasilnya adalah rantai yang konsisten secara internal, dan verifikator hash-saja tidak dapat membedakannya dari rantai asli. Hash chain baru bermakna apabila hash kepala rantai disimpan di tempat yang tidak dapat disentuh penyerang, atau apabila terdapat unsur rahasia berupa HMAC maupun tanda tangan digital.

**2. Siapa yang dapat memverifikasi log pada HMAC dan pada tanda tangan digital, serta implikasinya bagi auditor eksternal?**
HMAC memakai satu kunci simetris untuk membuat dan memverifikasi tag. Setiap pihak yang mampu memverifikasi juga mampu memalsukan tag yang sah, sehingga HMAC tidak menyediakan sifat nirsangkal. Pada tanda tangan digital, pembuatan tanda tangan memakai kunci privat, sedangkan verifikasi memakai kunci publik. Siapa pun dapat memverifikasi tanpa dapat memalsukan. Implikasinya, penggunaan HMAC mengharuskan penyerahan kunci rahasia kepada auditor sehingga memperbesar risiko kebocoran, sedangkan tanda tangan digital memungkinkan auditor eksternal bekerja secara independen hanya dengan kunci publik bendahara.

**3. Bagaimana kunci HMAC dan kunci privat disimpan, dirotasi, dan dicabut bila bocor?**

| Aspek                 | Kunci HMAC                                                                                                             | Kunci privat tanda tangan                                                                                                                                                    |
| --------------------- | ---------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Penyimpanan           | _Secret manager_, tidak ditanam dalam kode                                                                             | HSM, token keamanan, atau berkas terenkripsi dengan _passphrase_ kuat dan akses terbatas                                                                                     |
| Rotasi                | Berkala, saat pergantian pengelola, atau saat terindikasi bocor. Kunci berbeda per periode membatasi dampak kebocoran. | Sama, disertai _key ID_ pada setiap checkpoint. Kunci publik lama tetap disimpan untuk memverifikasi log terdahulu.                                                          |
| Pencabutan bila bocor | Kunci dicabut dan diganti. Kepercayaan pada tag terkait gugur, tetapi checkpoint bertanda tangan tetap valid (A6).     | Kunci publik dicabut, pasangan kunci baru diterbitkan, dan checkpoint baru dibuat. Checkpoint lama tepercaya hanya bila ada bukti independen bahwa dibuat sebelum kebocoran. |

### 4.6 Keterbatasan

- Kunci HMAC diturunkan secara deterministik dari seed dan pasangan kunci Ed25519 dibangkitkan pada setiap eksekusi notebook. Manajemen kunci produksi belum diimplementasikan.
- Checkpoint disimpan bersama log. Penyerang yang dapat menghapus seluruh batch beserta checkpoint-nya tidak terdeteksi oleh mekanisme saat ini. Diperlukan penyimpanan checkpoint terpisah atau jangkar eksternal (_anchoring_).
- Waktu verifikasi diukur pada satu lingkungan dan dipengaruhi variasi antarlari.
- Data bersifat sintetis dan serangan dimodelkan pada satu titik sasaran (indeks tengah log).

---

## 5. Kesimpulan

1. **Perancangan dan implementasi.** Sistem log-audit berhasil dibangun dengan Python dengan menggabungkan SHA-256 Hash Chain (urutan entri), HMAC-SHA256 (integritas dan autentikasi simetris), Merkle Tree SHA-256 (bukti integritas dan lokalisasi), serta tanda tangan digital Ed25519 (autentikasi checkpoint). Kombinasi ini memungkinkan auditor memverifikasi log secara independen hanya dengan kunci publik.
2. **Efektivitas mekanisme.** Seluruh verifikator mendeteksi manipulasi sederhana (A1–A4). Pada penghitungan ulang rantai (A5), V-hash gagal sedangkan V-hmac dan V-ttd berhasil. Pada kebocoran kunci HMAC (A6) dan pemotongan log (A7), hanya V-ttd yang tetap mendeteksi.
3. **Ketahanan sistem.** V-ttd terbukti paling tangguh karena mendeteksi seluruh tujuh skenario serangan. Tanda tangan Ed25519 pada checkpoint menjaga validitas log meskipun hash chain atau kunci HMAC telah dikompromikan.
4. **Kinerja dan lokalisasi.** Seluruh serangan A1–A4 terlokalisasi dengan tepat (±1). Verifikasi penuh tumbuh linear dari sekitar 10 ms (1.000 entri) menjadi sekitar 110 ms (10.000 entri), sedangkan verifikasi satu entri melalui bukti Merkle tetap sekitar 0,75 ms. Overhead penyimpanan sekitar 96 byte per entri.
5. **Rekomendasi mitigasi.** Keamanan sistem bergantung pada manajemen kunci yang baik: kunci HMAC pada _secret manager_, kunci privat Ed25519 pada HSM atau token tepercaya, disertai rotasi berkala, _key ID_, dan prosedur pencabutan saat terjadi kebocoran. Checkpoint sebaiknya disimpan di lokasi terpisah dari log untuk menutup celah penghapusan batch beserta checkpoint-nya.

Secara keseluruhan, integrasi keempat primitif terbukti efektif membangun sistem log-audit yang utuh, terautentikasi, dan dapat diverifikasi secara independen oleh auditor eksternal. Tanda tangan digital pada checkpoint merupakan elemen krusial dalam arsitektur tersebut.
