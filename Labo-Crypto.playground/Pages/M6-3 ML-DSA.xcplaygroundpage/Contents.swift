/*:
 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Suivant ▶︎](@next)

 # Module 6 · 3 — ML-DSA : la signature post-quantique
 **La question :** combien pèse une signature qui résiste à l'ordinateur quantique ?

 **Ce que montre cette page :**
 1. une paire ML-DSA-65, une signature, sa vérification, puis un message modifié ;
 2. la signature qu'**OpenSSL** a faite sur le message du kit, **vérifiée par CryptoKit** ;
 3. le tableau des tailles : Ed25519 contre ML-DSA-65.

 - Note: CryptoKit, macOS 26 ou plus récent (`MLDSA65`).
 */
import CryptoKit
import Foundation

//: ## 1. Signer et vérifier
let alice = try! MLDSA65.PrivateKey()
let message = Data(Kit6.message.utf8)
let signature = try! alice.signature(for: message)
print("Signature :", signature.count, "octets")
print("Valide ?", alice.publicKey.isValidSignature(signature, for: message))
var modifie = message
modifie[modifie.startIndex + 25] ^= 1
print("Message modifié d'un bit, valide ?", alice.publicKey.isValidSignature(signature, for: modifie))

//: ## 2. Une signature faite par OpenSSL
let aliceOpenSSL = try! MLDSA65.PublicKey(rawRepresentation: Data(hexa: Kit6.aliceMLDSAPublique))
let signatureOpenSSL = Data(hexa: Kit6.signatureMLDSA)
print("\nSignature d'OpenSSL (\(signatureOpenSSL.count) octets) valide pour CryptoKit ?",
      aliceOpenSSL.isValidSignature(signatureOpenSSL, for: message))

//: ## 3. Les tailles
let ed = Curve25519.Signing.PrivateKey()
let sigEd = try! ed.signature(for: message)
print("\nAlgorithme     clé publique   signature")
print("Ed25519        \(ed.publicKey.rawRepresentation.count)             \(sigEd.count)")
print("ML-DSA-65      \(alice.publicKey.rawRepresentation.count)           \(signature.count)")

/*:
 ## ✅ Résultats attendus et explications
 - **Signature** → **3 309 octets** ; valide → `true` ; message modifié → `false`.
 - **Signature d'OpenSSL** → `true` : `openssl pkeyutl -sign -rawin` et CryptoKit appliquent la même norme (FIPS 204, ML-DSA « pur », contexte vide). Java la vérifie aussi (atelier 6).
 - **Tailles** → Ed25519 : 32 et 64 octets ; ML-DSA-65 : **1 952** et **3 309** octets. *Pourquoi c'est important :* un certificat contient une clé publique et une signature ; une chaîne TLS en ML-DSA pèserait une dizaine de kilo-octets. C'est pourquoi **les certificats du Web ne sont pas encore post-quantiques**, alors que l'échange de clés l'est déjà.
 - ML-DSA, comme ECDSA, ajoute de l'aléa : deux signatures du même message diffèrent (la page M2-1 l'avait montré pour Ed25519 dans CryptoKit).

 **À retenir :** la signature post-quantique existe et elle est rapide ; son obstacle est la taille. La migration des signatures est moins urgente que celle de l'échange de clés : une signature n'est menacée qu'au moment où on la vérifie.

 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Suivant ▶︎](@next)
 */
