/*:
 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Suivant ▶︎](@next)

 # Module 4 · 3 — ECIES : l'enveloppe à courbe elliptique d'Apple
 **La question :** peut-on faire une enveloppe hybride avec une clé elliptique, par exemple une clé protégée par la Secure Enclave ?

 **Ce que montre cette page :**
 1. ECIES sur P-256 (`eciesEncryptionCofactorX963SHA256AESGCM`) : une clé **éphémère** P-256, un accord de clé avec la clé publique de Bob, une dérivation (X9.63), puis AES-GCM ;
 2. le contenu de l'enveloppe : la clé publique éphémère (65 octets) ‖ chiffré ‖ tag.

 - Note: Framework **Security**, Mac seulement. Les clés P-256 de la Secure Enclave s'utilisent de la même façon (la clé privée ne quitte jamais la puce).
 */
import Foundation
import Security

var erreur: Unmanaged<CFError>?
let attributs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits as String: 256]
let bobPrivee = SecKeyCreateRandomKey(attributs as CFDictionary, &erreur)!
let bobPublique = SecKeyCopyPublicKey(bobPrivee)!

let message = Data("Bonjour labo".utf8)
let enveloppe = SecKeyCreateEncryptedData(bobPublique, .eciesEncryptionCofactorX963SHA256AESGCM, message as CFData, &erreur)! as Data
let ouvert = SecKeyCreateDecryptedData(bobPrivee, .eciesEncryptionCofactorX963SHA256AESGCM, enveloppe as CFData, &erreur)! as Data

afficher("Enveloppe", enveloppe)
afficher("  clé éphémère", enveloppe.prefix(65))
afficher("  chiffré + tag", enveloppe.dropFirst(65))
print("Bob lit :", String(decoding: ouvert, as: UTF8.self))

/*:
 ## ✅ Résultats attendus et explications
 - **Enveloppe** → **93 octets** = 65 (clé publique éphémère P-256, forme non compressée : `04` ‖ x ‖ y) + 12 (message) + 16 (tag). *Pourquoi :* la clé publique éphémère d'Alice voyage avec le message, comme l'`epk` d'un JWE en ECDH-ES. La clé éphémère commence toujours par `04`.
 - **Bob lit** → « Bonjour labo ».

 **À retenir :** même idée que la page M4-1 (accord de clé, dérivation, AES-GCM), mais au format d'Apple. Deux particularités, connues des développeurs qui doivent l'échanger avec d'autres plateformes : la dérivation est X9.63 (pas HKDF), et l'AAD n'est pas utilisé.

 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Suivant ▶︎](@next)
 */
