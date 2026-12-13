/*:
 [◀︎ Précédent](@previous) · [Sommaire](Sommaire)

 # Module 4 · 4 — HPKE : l'hybride moderne en un seul appel
 **La question :** X25519, puis HKDF, puis AES-GCM… N'existe-t-il pas une recette normalisée qui fait tout d'un coup ?

 **Ce que montre cette page :**
 1. HPKE (RFC 9180, 2022) : Alice n'a besoin que de la clé **publique** de Bob ;
 2. ce qu'elle envoie : une **clé éphémère encapsulée** (32 octets en X25519) et le chiffré avec son tag ;
 3. Bob ouvre avec sa clé privée ; un AAD différent est refusé.

 - Note: HPKE = l'accord de clé (KEM) + la dérivation (KDF) + le chiffrement authentifié (AEAD), exactement l'enchaînement de la page M4-1, mais normalisé. On le trouve dans MLS (messagerie de groupe) et dans ECH (TLS).
 */
import CryptoKit
import Foundation

// La suite : X25519 pour l'accord de clé, HKDF-SHA256, AES-256-GCM.
let suite = HPKE.Ciphersuite(kem: .Curve25519_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .AES_GCM_256)
let info = Data("enveloppe".utf8)
let aad = Data("station=Asnieres".utf8)

let bob = Curve25519.KeyAgreement.PrivateKey()

//: ## 1. Alice chiffre avec la seule clé publique de Bob
var alice = try! HPKE.Sender(recipientKey: bob.publicKey, ciphersuite: suite, info: info)
let chiffre = try! alice.seal(Data("Bonjour labo".utf8), authenticating: aad)
afficher("Clé éphémère encapsulée", alice.encapsulatedKey)
afficher("Chiffré + tag           ", chiffre)

//: ## 2. Bob ouvre avec sa clé privée
var bobRecoit = try! HPKE.Recipient(privateKey: bob, ciphersuite: suite, info: info, encapsulatedKey: alice.encapsulatedKey)
let clair = try! bobRecoit.open(chiffre, authenticating: aad)
print("Bob lit :", String(decoding: clair, as: UTF8.self))

//: ## 3. Un AAD différent
var bobBis = try! HPKE.Recipient(privateKey: bob, ciphersuite: suite, info: info, encapsulatedKey: alice.encapsulatedKey)
do {
    _ = try bobBis.open(chiffre, authenticating: Data("station=Paris".utf8))
    print("AAD modifié : accepté ?!")
} catch {
    print("AAD modifié : refusé")
}

/*:
 ## ✅ Résultats attendus et explications
 - **Clé éphémère encapsulée** → **32 octets**, différents à chaque lancement. *Pourquoi :* c'est la clé publique X25519 éphémère d'Alice ; Bob en a besoin pour refaire l'accord de clé.
 - **Chiffré + tag** → **28 octets** : 12 de message et 16 de tag. *Pourquoi :* AES-GCM. Le nonce n'est pas transmis : HPKE le dérive du secret, avec un compteur.
 - **Bob lit** → « Bonjour labo ».
 - **AAD modifié** → **refusé**.

 **À retenir :** HPKE évite de recoller soi-même les morceaux (et d'oublier le sel, l'info ou un nonce unique). C'est la forme normalisée de ce que fait le TP à la main.

 [◀︎ Précédent](@previous) · [Sommaire](Sommaire)
 */
