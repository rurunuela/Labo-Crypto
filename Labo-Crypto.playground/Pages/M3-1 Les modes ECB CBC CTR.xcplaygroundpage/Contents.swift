/*:
 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Suivant ▶︎](@next)

 # Module 3 · 1 — Les modes ECB, CBC et CTR, vus à bas niveau
 **La question :** AES chiffre un bloc de 16 octets. Comment chiffre-t-on un message qui n'en fait pas exactement 16, ou qui en fait des milliers ?

 **Ce que montre cette page :**
 1. le même message chiffré en ECB, CBC et CTR, avec **la même clé et le même IV que le TP 3** : on obtient **le même hexadécimal qu'OpenSSL** ;
 2. le **padding** révélé, en déchiffrant sans le retirer ;
 3. deux blocs identiques en clair : **identiques en ECB**, différents en CBC et en CTR ;
 4. la **malléabilité de CTR** : « 6.4 » devient « 9.4 » sans connaître la clé.

 - Note: CryptoKit ne propose **que des modes authentifiés** (AES-GCM et ChaCha20-Poly1305). Pour ECB, CBC et CTR, cette page utilise **CommonCrypto**, l'ancienne bibliothèque d'Apple (fonctions dans `Sources/Module3.swift`). Elle ne s'exécute que sur Mac.
 */
import Foundation

// Les valeurs du TP 3 : une clé AES-128 et un IV, donnés en hexadécimal.
let cle = Data(hexa: "000102030405060708090a0b0c0d0e0f")
let iv = Data(hexa: "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
let bonjour = Data("Bonjour labo".utf8)

//: ## 1. Le même message dans trois modes
let ecb = aesCommonCrypto(.ecb, chiffrer: true, cle: cle, iv: nil, donnees: bonjour, remplissage: true)!
let cbc = aesCommonCrypto(.cbc, chiffrer: true, cle: cle, iv: iv, donnees: bonjour, remplissage: true)!
let ctr = aesCommonCrypto(.ctr, chiffrer: true, cle: cle, iv: iv, donnees: bonjour, remplissage: false)!
print("Clair « Bonjour labo » :", bonjour.count, "octets")
afficher("ECB", ecb)
afficher("CBC", cbc)
afficher("CTR", ctr)

//: ## 2. Le padding révélé
//: On déchiffre le CBC **sans retirer le padding** : les octets ajoutés apparaissent.
let clairAvecPadding = aesCommonCrypto(.cbc, chiffrer: false, cle: cle, iv: iv, donnees: cbc, remplissage: false)!
print("CBC déchiffré, padding compris :", clairAvecPadding.hexEspace)

//: ## 3. Deux blocs identiques en clair
let deuxBlocs = Data("Bloc identique !Bloc identique !".utf8)
let ecbBlocs = aesCommonCrypto(.ecb, chiffrer: true, cle: cle, iv: nil, donnees: deuxBlocs, remplissage: true)!
let cbcBlocs = aesCommonCrypto(.cbc, chiffrer: true, cle: cle, iv: iv, donnees: deuxBlocs, remplissage: true)!
let ctrBlocs = aesCommonCrypto(.ctr, chiffrer: true, cle: cle, iv: iv, donnees: deuxBlocs, remplissage: false)!
print("Clair :", deuxBlocs.blocs16)
print("ECB   :", ecbBlocs.blocs16)
print("CBC   :", cbcBlocs.blocs16)
print("CTR   :", ctrBlocs.blocs16)

//: ## 4. CTR : chiffré, mais pas protégé
//: L'attaquant ne connaît pas la clé. Il sait seulement que l'octet n° 20 est le « 6 » de la température.
let mesure = Data("2026-12-07;Asnieres;6.4".utf8)
let mesureChiffree = aesCommonCrypto(.ctr, chiffrer: true, cle: cle, iv: iv, donnees: mesure, remplissage: false)!
// « 6 » (0x36) XOR « 9 » (0x39) = 0x0f : on applique ce masque sur le chiffré.
let chiffreModifie = mesureChiffree.enModifiant(position: 20, xor: 0x36 ^ 0x39)
let mesureRecue = aesCommonCrypto(.ctr, chiffrer: false, cle: cle, iv: iv, donnees: chiffreModifie, remplissage: false)!
print("Envoyé :", String(decoding: mesure, as: UTF8.self))
print("Reçu   :", String(decoding: mesureRecue, as: UTF8.self))

/*:
 - Experiment: Remplacez « Bonjour labo » par « Bonjour labo !!! » (16 octets) : en ECB et en CBC, un bloc entier de padding s'ajoute (32 octets en tout).

 ## ✅ Résultats attendus et explications
 Valeurs vérifiées avec OpenSSL 3 (`openssl enc -aes-128-… -K … -iv …`).
 - **ECB** → 16 octets : `b45e565b55b24fb9755e2b694768a8da`. *Pourquoi :* 12 octets de message, complétés à un bloc de 16. Pas d'IV.
 - **CBC** → 16 octets : `7e81c72ffe5d3c3eb9029ed15216de56`. *Pourquoi :* même padding, mais le bloc est d'abord mélangé à l'IV.
 - **CTR** → **12 octets** : `24c8a9825b274368fb30bc68`. *Pourquoi :* CTR transforme AES en flot : pas de padding, le chiffré a la taille du clair.
 - **Le padding** → `42 6f 6e 6a 6f 75 72 20 6c 61 62 6f 04 04 04 04`. *Pourquoi :* il manquait 4 octets, on ajoute quatre fois `04` (padding PKCS#7).
 - **ECB, deux blocs identiques** → `59bb495d…9fbf | 59bb495d…9fbf | 954f64f2…4899`. *Pourquoi :* même bloc en clair, même bloc chiffré : c'est le pingouin. Le troisième bloc est un bloc entier de padding (16 fois `10`).
 - **CBC et CTR** → trois blocs (CBC) ou deux blocs (CTR) **tous différents**.
 - **CTR modifié** → reçu « 2026-12-07;Asnieres;**9.4** », sans aucune erreur. *Pourquoi :* en CTR, chiffré = clair XOR flot. Changer un bit du chiffré change le même bit du clair. Le chiffrement seul ne garantit pas l'intégrité : d'où GCM (page suivante).

 **À remarquer :** le CTR de « Bonjour labo » commence par `24c8a9…` et celui de « Bloc identique ! » par `24cba8…`. Même clé, même IV, donc même flot : les deux messages commencent par « Bo », et leurs chiffrés aussi. C'est l'amorce du problème du nonce réutilisé (page M3-3).

 ---
 ### Équivalent OpenSSL (TP 3)
 ```bash
 printf 'Bonjour labo' | openssl enc -aes-128-cbc -K 000102030405060708090a0b0c0d0e0f -iv f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff | xxd
 ```
 ### Équivalent Java (atelier 3, exercice 2)
 ```java
 Cipher cbc = Cipher.getInstance("AES/CBC/PKCS5Padding");
 cbc.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(cle, "AES"), new IvParameterSpec(iv));
 byte[] chiffre = cbc.doFinal("Bonjour labo".getBytes(StandardCharsets.UTF_8));
 ```

 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Suivant ▶︎](@next)
 */
