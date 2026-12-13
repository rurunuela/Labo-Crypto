/*:
 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Suivant ▶︎](@next)

 # Module 6 · 2 — L'hybride : X25519 + ML-KEM
 **La question :** comment profiter du post-quantique sans tout miser sur un algorithme jeune ?

 **Ce que montre cette page :**
 1. **l'hybride fait main**, comme à l'atelier Java 6 : secret ML-KEM ‖ secret X25519 → HKDF → une clé AES-256, **la même qu'en Java et qu'`openssl kdf`** ;
 2. **X-Wing**, l'hybride tout fait de CryptoKit, dans HPKE (module 4) : `XWingMLKEM768X25519_SHA256_AES_GCM_256`, la suite recommandée par Apple pour chiffrer vers une clé publique.

 - Note: CryptoKit, macOS 26 ou plus récent.
 */
import CryptoKit
import Foundation

//: ## 1. L'hybride fait main
let alice = try! Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(hexa: Kit6.aliceX25519Privee))
let bobPublique = try! Curve25519.KeyAgreement.PublicKey(rawRepresentation: Data(hexa: Kit6.bobX25519Publique))
let secretX25519 = try! alice.sharedSecretFromKeyAgreement(with: bobPublique).withUnsafeBytes { Data($0) }
let secretMLKEM = Data(hexa: Kit6.secretMLKEMAttendu)                 // le secret de la page M6-1
afficher("Secret X25519 (RFC 7748)", secretX25519)
afficher("Secret ML-KEM (kit)     ", secretMLKEM)
let entree = secretMLKEM + secretX25519                               // l'ordre de X25519MLKEM768 (RFC 10024)
let cle = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: entree), salt: Data("labo".utf8),
                                 info: Data("hybride".utf8), outputByteCount: 32)
let octetsCle = cle.withUnsafeBytes { Data($0) }
afficher("Clé hybride             ", octetsCle)
print("La même qu'en Java et qu'openssl kdf ?", octetsCle.hex == Kit6.cleHybrideAttendue)

//: ## 2. X-Wing dans HPKE
let bobXWing = try! XWingMLKEM768X25519.PrivateKey.generate()
let suite = HPKE.Ciphersuite.XWingMLKEM768X25519_SHA256_AES_GCM_256
var expediteur = try! HPKE.Sender(recipientKey: bobXWing.publicKey, ciphersuite: suite, info: Data("labo".utf8))
let chiffre = try! expediteur.seal(Data("Bonjour labo, en post-quantique".utf8))
print("\nClé encapsulée envoyée :", expediteur.encapsulatedKey.count, "octets ; message chiffré :", chiffre.count, "octets")
var destinataire = try! HPKE.Recipient(privateKey: bobXWing, ciphersuite: suite, info: Data("labo".utf8),
                                       encapsulatedKey: expediteur.encapsulatedKey)
print("Bob lit :", String(decoding: try! destinataire.open(chiffre), as: UTF8.self))

/*:
 ## ✅ Résultats attendus et explications
 - **Clé hybride** → `51171228…6e220359`, **la même qu'en Java et qu'`openssl kdf`** → `true`. *Pourquoi :* les deux secrets entrent ensemble dans HKDF ; pour retrouver la clé, il faut **les deux**. Si X25519 tombe demain (ordinateur quantique), le secret ML-KEM protège encore ; si ML-KEM cache une faiblesse (comme SIKE, cassé en 2022), X25519 tient.
 - **X-Wing** → une clé encapsulée de **1 120 octets** (1 088 de ML-KEM + 32 de X25519), un message de 31 + 16 = **47 octets** ; Bob lit « Bonjour labo, en post-quantique ». C'est le HPKE de la page M4-4, avec une clé encapsulée 35 fois plus grosse.

 **À retenir :** l'hybride, c'est **deux algorithmes, une seule clé**. TLS le fait déjà (X25519MLKEM768) ; HPKE avec X-Wing le fait pour chiffrer vers une clé publique.

 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Suivant ▶︎](@next)
 */
