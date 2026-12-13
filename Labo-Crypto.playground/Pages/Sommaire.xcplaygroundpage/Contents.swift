/*:
 # Labo Crypto — les outils cryptographiques d'Apple, pas à pas

 Ce playground sert à **tester les fonctions cryptographiques d'Apple** (CryptoKit et le framework Security), une page par opération.
 Il sert aussi de **référence pour les ateliers Java** : chaque page donne l'équivalent Java (JCA, JDK 25) et OpenSSL.

 ## Mode d'emploi
 - Affichez la documentation mise en forme : **Editor ▸ Show Rendered Markup**.
 - Exécutez une page avec le bouton ▶︎ en bas de l'éditeur. Les résultats s'affichent dans la console (**View ▸ Debug Area ▸ Activate Console**).
 - Les outils communs (affichage hexadécimal, générateur prévisible) sont dans `Sources/Outils.swift`.

 ## Module 1 — Tour d'horizon
 - [1 · Hasard](M1-1%20Hasard) — Bon et mauvais hasard *(Une clé doit être imprévisible)*
 - [2 · Chiffrer](M1-2%20Chiffrer) — Chiffrer et déchiffrer (AES-GCM) *(Confidentialité)*
 - [3 · Hacher](M1-3%20Hacher) — Empreinte SHA-256 *(Intégrité)*
 - [4 · Signer](M1-4%20Signer) — Signer et vérifier (Ed25519) *(Authenticité, non-répudiation)*
 - [5 · Échanger](M1-5%20Echanger) — Accord de clé (X25519) *(Secret partagé)*
 - [6 · Clés publiques](M1-6%20Cles%20publiques) — À quoi ressemble une clé publique *(Survol des formats)*

 ## Module 2 — Hachage et signatures
 - [M2-1 · Signatures déterministes ?](M2-1%20Signatures%20deterministes) — Ed25519, ECDSA P-256 et RSA-PSS : signer deux fois le même document
 - [M2-2 · Le nonce réutilisé (PS3)](M2-2%20Nonce%20reutilise%20PS3) — Deux signatures ECDSA avec le même nonce livrent la clé privée *(démo du module 2, à tester sur Mac)*
 - [M2-3 · Deux messages, même MD5](M2-3%20Meme%20MD5) — La collision de Wang et Yu : même MD5, SHA-256 différent *(1 min, pendant la slide du faux certificat)*
 - [M2-4 · Le CRC ne protège pas](M2-4%20Le%20CRC%20ne%20protege%20pas) — CRC recalculé par l'attaquant, collision CRC-32 en moins d'une seconde *(1 min, pendant les slides sur le CRC)*
 - [M2-5 · Effet avalanche](M2-5%20Effet%20avalanche) — Grilles de 256 bits, 131 bits changés *(secours de l'écran du Labo)*

 ## Module 3 — AES en profondeur
 - [M3-1 · Les modes ECB, CBC et CTR](M3-1%20Les%20modes%20ECB%20CBC%20CTR) — Même hexadécimal qu'OpenSSL, padding révélé, blocs répétés en ECB, malléabilité de CTR *(CommonCrypto, Mac seulement)*
 - [M3-2 · AES-GCM à bas niveau](M3-2%20GCM%20a%20bas%20niveau) — `combined` découpé (nonce, chiffré, tag), le format attendu par Java, AAD et altération *(démo du module 3)*
 - [M3-3 · Le nonce GCM réutilisé](M3-3%20Nonce%20GCM%20reutilise) — Connaître un message suffit pour lire l'autre *(démo du module 3)*
 - [M3-4 · ChaCha20-Poly1305](M3-4%20ChaChaPoly) — Même structure qu'AES-GCM, même valeur qu'en Java
 - [M3-5 · Mot de passe → clé](M3-5%20Mot%20de%20passe%20vers%20cle) — PBKDF2 écrit à la main avec HMAC : la même clé qu'OpenSSL ; le sel ; le coût

 ## Module 4 — Chiffrement hybride
 - [M4-1 · X25519, HKDF, AES-GCM](M4-1%20X25519%20HKDF%20AES-GCM) — Clés de la RFC 7748 : même secret, même clé AES qu'`openssl kdf` ; clés éphémères *(démo du module 4)*
 - [M4-2 · L'enveloppe RSA en un appel](M4-2%20Hybride%20RSA%20en%20un%20appel) — La limite de 190 octets de RSA-OAEP, puis RSA-OAEP + AES-GCM en un appel *(framework Security, Mac seulement)*
 - [M4-3 · ECIES P-256](M4-3%20ECIES%20P-256) — L'enveloppe elliptique d'Apple : clé éphémère ‖ chiffré ‖ tag *(framework Security, Mac seulement)*
 - [M4-4 · HPKE](M4-4%20HPKE) — La recette normalisée (RFC 9180) : clé encapsulée de 32 octets, chiffré, AAD

 ## Module 5 — Certificats et autorités de certification
 - [M5-1 · La clé et son enveloppe](M5-1%20La%20cle%20et%20son%20enveloppe) — ASN.1 lu octet par octet : clé X25519 de la RFC en DER (44 octets), Ed25519, P-256 (91), PEM, PKCS#8 (48) *(secours de la démo du module 5)*
 - [M5-2 · Lire un certificat](M5-2%20Lire%20un%20certificat) — Les trois blocs d'un certificat de 312 octets, la signature vérifiée à la main, l'empreinte d'OpenSSL ; `SecCertificate` *(partie 4 : Mac seulement)*
 - [M5-3 · La chaîne de confiance](M5-3%20Chaine%20de%20confiance) — `SecTrust` sur la PKI du TP 5 : intermédiaire manquant, mauvais nom, politique sans nom, date future *(framework Security, Mac seulement)*

 ## Module 6 — Post-quantique (macOS 26 ou plus récent)
 - [M6-1 · ML-KEM](M6-1%20ML-KEM) — Encapsuler, décapsuler ; ouvrir le chiffré d'OpenSSL : le même secret qu'OpenSSL et Java *(démo du module 6)*
 - [M6-2 · L'hybride X25519 + ML-KEM](M6-2%20Hybride%20X25519%20ML-KEM) — La clé hybride de l'atelier (la même qu'en Java et `openssl kdf`), puis HPKE avec X-Wing
 - [M6-3 · ML-DSA](M6-3%20ML-DSA) — Signer, vérifier, vérifier la signature d'OpenSSL ; les tailles comparées

 ## 🧪 Journal de test
 *Statut : pages du module 1 et page M2-1 exécutées avec succès sur Mac le 7 novembre 2026. Pages M2-2 à M2-5 exécutées avec succès sur Mac le 8 novembre 2026. Pages des modules 3 et 4 exécutées avec succès sur Mac (versions script), le 12 novembre 2026 pour le module 4, le 13 novembre 2026 pour le module 5, le 14 novembre 2026 pour le module 6.*
 Chaque page contient une section **« Résultats attendus et explications »**. Notez ici les écarts constatés.

 - ☐ **1 · Hasard** — conforme : … — remarques : …
 - ☐ **2 · Chiffrer** — conforme : … — remarques : …
 - ☐ **3 · Hacher** — conforme : … — remarques : …
 - ☐ **4 · Signer** — conforme : … — remarques : …
 - ☐ **5 · Échanger** — conforme : … — remarques : …
 - ☐ **6 · Clés publiques** — conforme : … — remarques : Taille de l'export RSA : 270 ?
 - ☑ **M2-1 · Signatures déterministes** — Ed25519 identiques : **false** (CryptoKit ajoute de l'aléa ; Java et OpenSSL : identiques) — ECDSA : false — RSA-PSS : false — toutes valides : true
 - ☑ **M2-2 · Le nonce réutilisé (PS3)** — conforme (même r, clé retrouvée, jeu pirate accepté, contrôle aléatoire négatif)
 - ☑ **M2-3 · Même MD5** — conforme
 - ☑ **M2-4 · CRC** — conforme
 - ☑ **M2-5 · Avalanche** — conforme
 - ☑ **M3-1 · Modes ECB, CBC, CTR** — conforme
 - ☑ **M3-2 · GCM à bas niveau** — conforme
 - ☑ **M3-3 · Nonce GCM réutilisé** — conforme
 - ☑ **M3-4 · ChaChaPoly** — conforme
 - ☑ **M3-5 · Mot de passe → clé** — conforme — durée fait main / CommonCrypto : 8,46 s / 0,17 s
 - ☑ **M4-1 · X25519, HKDF, AES-GCM** — conforme (clé `ceb98690…98b4`)
 - ☑ **M4-2 · Enveloppe RSA** — conforme : 190 accepté, 191 refusé ; enveloppe de 10 400 octets (384 + 10 000 + 16)
 - ☑ **M4-3 · ECIES P-256** — conforme : 93 octets (65 + 12 + 16)
 - ☑ **M4-4 · HPKE** — conforme
 - ☑ **M5-1 · La clé et son enveloppe** — conforme : 44 / 44 / 91 / 48 octets, PEM décodé = DER
 - ☑ **M5-2 · Lire un certificat** — conforme : 312 octets, signature `true` puis `false`, empreinte `DB:86…B9:A5` = OpenSSL ; Security : localhost, EC 256 bits, même DER, fin le 1er juin 2027
 - ☑ **M5-3 · La chaîne de confiance** — conforme : 1 accepté (3), 2 refusé (« not trusted »), 3 refusé (« name does not match »), 4a accepté, 4b refusé, 5 refusé (« expired »)
 - ☑ **M6-1 · ML-KEM** — conforme : 1 184 / 64 / 1 088 octets, secrets identiques, kit `fdd7e5c7…` = OpenSSL et Java
 - ☑ **M6-2 · Hybride** — conforme : clé `51171228…` = Java et openssl kdf ; X-Wing : 1 120 octets, 47 octets, message lu
 - ☑ **M6-3 · ML-DSA** — conforme : 3 309 octets, true, false ; signature d'OpenSSL → true ; 32/64 et 1 952/3 309

 ---
 [Commencer ▶︎](@next)
 */
