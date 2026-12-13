/*:
 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Suivant ▶︎](@next)

 # Module 5 · 1 — La clé et son enveloppe : lire l'ASN.1
 **La question :** une clé X25519 fait 32 octets. Pourquoi le fichier `alice-x25519-rfc-pub.der` en fait-il 44 ?

 **Ce que montre cette page :**
 1. la clé publique X25519 d'Alice (RFC 7748) **emballée en DER** : 12 octets d'étiquette, puis les 32 octets de la clé ;
 2. le découpage **TLV** (type, longueur, valeur), comme `openssl asn1parse -i` ;
 3. Ed25519 : seul l'identifiant change ;
 4. une clé P-256 : 91 octets, deux identifiants ; et sa version PEM ;
 5. la clé privée au format PKCS#8 : 48 octets, l'en-tête du kit du TP 4.

 - Note: CryptoKit ne donne les clés Curve25519 qu'en **brut** (`rawRepresentation`, 32 octets) : on ajoute l'en-tête nous-mêmes. C'est exactement ce que fait OpenSSL.
 */
import CryptoKit
import Foundation

//: ## 1. La clé publique d'Alice, emballée en DER
let cleAlice = Data(hexa: Kit5.aliceX25519)                     // les 32 octets de la RFC 7748
let enteteX25519 = Data(hexa: "302a300506032b656e032100")         // les 12 octets d'étiquette
let derAlice = enteteX25519 + cleAlice
afficher("Clé brute", cleAlice)
afficher("Clé en DER", derAlice)

//: ## 2. Le découpage TLV
print("\n-- asn1parse de la clé X25519 --")
afficherDER(derAlice, apercu: 32)
// Les mêmes 44 octets que le fichier du kit, et qu'OpenSSL :
//   openssl pkey -pubin -inform DER -in kit-tp5/reference/alice-x25519-rfc-pub.der -noout -text

//: ## 3. Ed25519 : même structure, un seul octet change
let signature = Curve25519.Signing.PrivateKey()
let derEd = Data(hexa: "302a300506032b6570032100") + signature.publicKey.rawRepresentation
print("\n-- asn1parse d'une clé Ed25519 --")
afficherDER(derEd)

//: ## 4. Une clé P-256 : CryptoKit sait l'écrire en DER et en PEM
let p256 = P256.Signing.PrivateKey()
let derP256 = p256.publicKey.derRepresentation
afficher("\nClé publique P-256 en DER", derP256)
afficherDER(derP256)
print("\nLa même en PEM (le DER en Base64, entre deux lignes) :")
print(p256.publicKey.pemRepresentation)
print("Le PEM décodé redonne le DER ?", derDepuisPEM(p256.publicKey.pemRepresentation) == derP256)

//: ## 5. La clé privée au format PKCS#8
let privee = Curve25519.KeyAgreement.PrivateKey()
let pkcs8 = Data(hexa: "302e020100300506032b656e04220420") + privee.rawRepresentation
afficher("\nClé privée X25519 en PKCS#8", pkcs8)
afficherDER(pkcs8)

print("\nTailles : X25519", derAlice.count, "· Ed25519", derEd.count, "· P-256", derP256.count, "octets")

/*:
 ## ✅ Résultats attendus et explications
 - **Clé en DER** → **44 octets** : `302a300506032b656e032100` puis `8520f009…4e6a`. *Pourquoi :* `30 2a` = une SEQUENCE de 42 octets ; `30 05` = la SEQUENCE de l'algorithme ; `06 03 2b 65 6e` = l'identifiant 1.3.101.110, X25519 ; `03 21 00` = un BIT STRING de 33 octets dont le premier vaut `00` ; puis la clé.
 - **asn1parse** → 4 lignes : `SEQUENCE` (l=42), `SEQUENCE` (l=5), `OBJECT IDENTIFIER 1.3.101.110 = X25519`, `BIT STRING` (l=33). Les offsets 0, 2, 4, 9 sont ceux d'`openssl asn1parse`.
 - **Ed25519** → identique, sauf `1.3.101.112 = Ed25519` (`2b 65 70`) et la clé (tirée au hasard).
 - **P-256** → **91 octets** : deux identifiants (`id-ecPublicKey`, puis la courbe `P-256 (prime256v1)`), et un BIT STRING de 66 octets : `00`, puis `04` (point non compressé), x (32 octets), y (32 octets).
 - **PEM décodé = DER** → `true`.
 - **PKCS#8** → **48 octets** : `302e020100300506032b656e04220420` + 32 octets. Une SEQUENCE qui contient une version (`INTEGER 0`), l'algorithme, et un OCTET STRING qui contient lui-même un OCTET STRING de 32 octets : la clé. C'est l'en-tête des clés privées du kit du TP 4.
 - **Tailles** → 44, 44, 91. (Une clé RSA-3072 ferait 422 octets.)

 **À retenir :** un fichier de clé, c'est **une étiquette + la clé**. L'étiquette dit ce que sont les octets qui suivent : sans elle, 32 octets X25519, Ed25519 ou aléatoires sont indiscernables.

 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Suivant ▶︎](@next)
 */
