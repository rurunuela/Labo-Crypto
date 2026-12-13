# Scripts du Labo Crypto (version Terminal)

Chaque fichier reprend une page du playground `Labo-Crypto.playground`, avec les outils partagés inclus.
Ils servent de **solution de secours** si le playground ne s'exécute pas dans Xcode, et à **tester vite** une opération.

```bash
cd playground/scripts
xcrun swift M1-4-signer.swift
```

| Script | Page |
|---|---|
| `M1-1-hasard.swift` | Bon et mauvais hasard |
| `M1-2-chiffrer.swift` | Chiffrer et déchiffrer (AES-GCM) |
| `M1-3-hacher.swift` | Empreinte SHA-256 |
| `M1-4-signer.swift` | Signer et vérifier (Ed25519), avec le test du déterminisme |
| `M1-5-echanger.swift` | Accord de clé (X25519) |
| `M1-6-cles-publiques.swift` | À quoi ressemble une clé publique |
| `M2-1-signatures-deterministes.swift` | Module 2 : signer deux fois le même document (Ed25519, ECDSA P-256, RSA-PSS) |
| `M2-2-nonce-reutilise-ps3.swift` | Module 2 : l'erreur de la PS3, deux signatures ECDSA avec le même nonce livrent la clé privée |
| `M2-3-meme-md5.swift` | Module 2 : deux messages différents, même empreinte MD5 |
| `M2-4-crc-ne-protege-pas.swift` | Module 2 : un CRC recalculé par l'attaquant, une collision CRC-32 en moins d'une seconde |
| `M2-5-effet-avalanche.swift` | Module 2 : l'effet avalanche en grilles de bits |
| `M3-1-modes-ecb-cbc-ctr.swift` | Module 3 : ECB, CBC et CTR à bas niveau (CommonCrypto), padding, malléabilité de CTR |
| `M3-2-gcm-bas-niveau.swift` | Module 3 : AES-GCM découpé (nonce, chiffré, tag), format Java, AAD |
| `M3-3-nonce-gcm-reutilise.swift` | Module 3 : un nonce GCM réutilisé, le second message lu sans la clé |
| `M3-4-chachapoly.swift` | Module 3 : ChaCha20-Poly1305, même structure qu'AES-GCM |
| `M3-5-mot-de-passe-vers-cle.swift` | Module 3 : PBKDF2 écrit à la main, la même clé qu'OpenSSL |
| `M4-1-x25519-hkdf-aes-gcm.swift` | Module 4 : X25519 avec les clés de la RFC 7748, HKDF (même clé qu'`openssl kdf`), AES-GCM, clés éphémères |
| `M4-2-enveloppe-rsa.swift` | Module 4 : la limite de RSA-OAEP, puis l'enveloppe RSA-OAEP + AES-GCM en un appel (framework Security) |
| `M4-3-ecies-p256.swift` | Module 4 : l'enveloppe ECIES P-256 d'Apple (framework Security) |
| `M4-4-hpke.swift` | Module 4 : HPKE (RFC 9180), clé encapsulée, chiffré, AAD |
| `M5-1-cle-et-enveloppe.swift` | Module 5 : ASN.1 lu octet par octet (X25519, Ed25519, P-256, PEM, PKCS#8) |
| `M5-2-lire-un-certificat.swift` | Module 5 : les trois blocs d'un certificat, la signature vérifiée à la main, l'empreinte ; `SecCertificate` |
| `M5-3-chaine-de-confiance.swift` | Module 5 : `SecTrust` sur la PKI du TP 5 (intermédiaire, nom, date) |
| `M6-1-ml-kem.swift` | Module 6 : ML-KEM-768, encapsulation, et le chiffré d'OpenSSL |
| `M6-2-hybride.swift` | Module 6 : l'hybride X25519 + ML-KEM fait main, puis HPKE X-Wing |
| `M6-3-ml-dsa.swift` | Module 6 : ML-DSA-65, et la signature d'OpenSSL |

Prérequis : macOS 26 et Xcode. **Utilisez `xcrun swift`** : il garantit l'emploi de la chaîne d'outils d'Xcode (avec CryptoKit), même si un autre Swift est installé (swift.org, swiftly).

Pour lancer **tous les scripts d'un module** (un seul fichier par appel de `xcrun swift`) :

```bash
for f in M4-*.swift; do echo "=== $f"; xcrun swift "$f"; done
```
