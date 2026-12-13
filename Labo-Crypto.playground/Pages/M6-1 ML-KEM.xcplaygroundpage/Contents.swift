/*:
 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Suivant ▶︎](@next)

 # Module 6 · 1 — ML-KEM : un secret encapsulé
 **La question :** à quoi ressemble l'échange de clés post-quantique, et en quoi diffère-t-il d'X25519 ?

 **Ce que montre cette page :**
 1. une paire ML-KEM-768 : une clé publique de **1 184 octets** (contre 32 pour X25519) ;
 2. Alice **encapsule** : un secret de 32 octets et un chiffré de 1 088 octets ; Bob **décapsule** : le même secret ;
 3. **la clé de Bob générée par OpenSSL** (kit du TP 6) : CryptoKit ouvre le chiffré fabriqué par OpenSSL et retrouve **le même secret** qu'OpenSSL et Java.

 - Note: CryptoKit, macOS 26 ou plus récent (`MLKEM768`). Les valeurs du kit sont dans `Sources/Module6.swift`.
 */
import CryptoKit
import Foundation

//: ## 1. La paire de Bob
let bob = try! MLKEM768.PrivateKey()
afficher("Clé publique ML-KEM-768 de Bob", bob.publicKey.rawRepresentation.prefix(16))
print("Taille de la clé publique :", bob.publicKey.rawRepresentation.count, "octets ; X25519 :", Curve25519.KeyAgreement.PrivateKey().publicKey.rawRepresentation.count, "octets")
print("Graine de la clé privée   :", bob.seedRepresentation.count, "octets")

//: ## 2. Alice encapsule, Bob décapsule
let enveloppe = try! bob.publicKey.encapsulate()
let secretAlice = enveloppe.sharedSecret.withUnsafeBytes { Data($0) }
afficher("\nSecret d'Alice", secretAlice)
print("Chiffré envoyé à Bob :", enveloppe.encapsulated.count, "octets")
let secretBob = try! bob.decapsulate(enveloppe.encapsulated).withUnsafeBytes { Data($0) }
afficher("Secret de Bob ", secretBob)
print("Identiques ?", secretAlice == secretBob)

//: ## 3. Avec la clé et le chiffré d'OpenSSL (kit du TP 6)
let bobOpenSSL = try! MLKEM768.PrivateKey(seedRepresentation: Data(hexa: Kit6.bobMLKEMGraine), publicKey: nil)
let secretKit = try! bobOpenSSL.decapsulate(Data(hexa: Kit6.chiffreMLKEM)).withUnsafeBytes { Data($0) }
afficher("\nSecret retrouvé par CryptoKit", secretKit)
print("Le même qu'OpenSSL et Java ?", secretKit.hex == Kit6.secretMLKEMAttendu)

/*:
 ## ✅ Résultats attendus et explications
 - **Clé publique** → **1 184 octets** ; X25519 : 32. **Graine** → **64 octets** (d ‖ z) : toute la clé privée se recalcule à partir d'elle ; c'est aussi ce que stocke Java (86 octets en PKCS#8) et ce qu'affiche `openssl pkey -text` (`seed:`).
 - **Secret** → 32 octets, **identiques** chez Alice et Bob ; **chiffré** → **1 088 octets**. *Pourquoi :* c'est **Alice** qui tire le secret et l'« enferme » pour la clé publique de Bob. Un KEM ressemble à l'enveloppe RSA du module 4, pas à l'accord X25519 où le secret naît des deux côtés.
 - **Kit** → `fdd7e5c7…c7b262`, **le même qu'OpenSSL et Java** → `true`. Trois outils, une même norme (FIPS 203), un même secret.

 **À retenir :** ML-KEM est rapide ; son prix est la taille (1 184 + 1 088 octets échangés, contre 32 + 32 pour X25519).

 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Suivant ▶︎](@next)
 */
