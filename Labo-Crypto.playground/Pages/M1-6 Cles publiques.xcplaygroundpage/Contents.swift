/*:
 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Module 2 ▶︎](@next)

 # 6 · À quoi ressemble une clé publique ?
 **Survol :** les formats détaillés (DER, PEM, ASN.1) sont vus au **module 5**.

 **À retenir :** une clé publique **RSA**, ce sont **deux nombres** (n et e). Une clé publique **elliptique**, c'est **un point** sur une courbe.

 ## Ce qu'on utilise sur cette page
 - `rawRepresentation` (Curve25519) : les 32 octets de la clé publique.
 - `x963Representation` (P-256) : le point complet, soit `04` suivi de x et de y.
 - `SecKeyCreateRandomKey` et `SecKeyCopyExternalRepresentation` (framework **Security**) : CryptoKit ne gère pas RSA, on passe donc par le framework Security d'Apple.
 */
import CryptoKit
import Foundation
import Security

//: ## Courbes 25519 : 32 octets
//: X25519 (échange de clés) et Ed25519 (signature) : une seule coordonnée suffit à décrire le point.
let publiqueX25519 = Curve25519.KeyAgreement.PrivateKey().publicKey.rawRepresentation
let publiqueEd25519 = Curve25519.Signing.PrivateKey().publicKey.rawRepresentation
afficher("X25519 ", publiqueX25519)
afficher("Ed25519", publiqueEd25519)

/*:
 ## P-256 : un point (x, y)
 **P-256** (aussi appelée **secp256r1**, ou **prime256v1** chez OpenSSL) est la courbe elliptique normalisée par le NIST, la plus répandue : certificats web, TLS, passkeys, Secure Enclave d'Apple…
 - Note: P-256 est **présentée en détail au module 2**, là où on commence à l'utiliser pour signer (ECDSA). Ici, on regarde seulement à quoi ressemble sa clé publique.
 */
let publiqueP256 = P256.KeyAgreement.PrivateKey().publicKey
// Le point complet : 1 octet « 04 », puis x (32 octets), puis y (32 octets).
let point = publiqueP256.x963Representation
afficher("P-256 (04|x|y)", point)
afficher("   x", Data(point[1...32]))
afficher("   y", Data(point[33...64]))

//: ## RSA-2048 : deux nombres (framework Security)
// Paramètres de la clé à générer : type RSA, 2048 bits.
let attributs: [String: Any] = [
    kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
    kSecAttrKeySizeInBits as String: 2048
]
var erreur: Unmanaged<CFError>?
if let priveeRSA = SecKeyCreateRandomKey(attributs as CFDictionary, &erreur),
   let publiqueRSA = SecKeyCopyPublicKey(priveeRSA),
   let exportRSA = SecKeyCopyExternalRepresentation(publiqueRSA, &erreur) as Data? {
    // L'export contient n (256 octets), e (65537) et quelques octets d'étiquettes (module 5).
    print("RSA-2048 : clé publique exportée en \(exportRSA.count) octets (n = 256 octets, plus e et les étiquettes)")
}

//: ## Le comparatif
print("Tailles des clés publiques :")
print("  RSA-2048          : n = 256 octets (+ e)")
print("  P-256             : \(point.count) octets")
print("  X25519 / Ed25519  : \(publiqueX25519.count) octets")

/*:
 - Experiment: Relancez la page : toutes les clés changent, mais les tailles restent les mêmes. Le premier octet du point P-256 vaut toujours `04`.

 ## ✅ Résultats attendus et explications
 - **X25519 / Ed25519** → **32 octets**. *Pourquoi :* ces courbes ont été conçues pour être compactes ; une seule coordonnée suffit.
 - **P-256** → **65 octets** = `04` + x (32) + y (32). *Pourquoi :* c'est le point entier ; `04` signifie « forme complète », celle qu'utilisent TLS et les certificats.
 - **RSA-2048 exporté** → **270 octets**. *Pourquoi :* n fait 256 octets (plus un octet `00` de signe), e = 65537 tient sur 3 octets, et il y a quelques en-têtes. C'est le format PKCS#1.

 **Remarques**
 - **270 octets ici, 294 avec OpenSSL :** `SecKeyCopyExternalRepresentation` exporte la clé RSA « nue » (PKCS#1). `openssl pkey -pubout` ajoute l'identifiant d'algorithme (format SPKI), soit 24 octets de plus. Ce sont les mêmes n et e : les formats sont vus au module 5.
 - À sécurité comparable, une clé publique elliptique est **4 à 8 fois plus courte** qu'une clé publique RSA.
 - Au module 1, on retient seulement : **RSA = deux nombres, elliptique = un point.**

 ---
 ### Équivalent OpenSSL (survol)
 ```bash
 openssl pkey -pubin -in rsa_pub.pem -text -noout     # n (Modulus) et e (Exponent)
 openssl ec -pubin -in p256_pub.pem -text -noout       # le point : 04 | x | y
 ```

 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Module 2 ▶︎](@next)
 */
