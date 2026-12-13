/*:
 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Suivant ▶︎](@next)

 # Module 4 · 2 — L'enveloppe RSA, et sa limite
 **La question :** pourquoi ne pas chiffrer directement les données en RSA ? Et que font les systèmes à la place ?

 **Ce que montre cette page :**
 1. la **limite** de RSA-OAEP : 190 octets au plus avec une clé de 2 048 bits ;
 2. l'**enveloppe hybride en un seul appel** avec le framework Security d'Apple (`rsaEncryptionOAEPSHA256AESGCM`) : RSA-OAEP pour une clé AES neuve, AES-GCM pour les données ;
 3. la **taille** de l'enveloppe, et ce qu'elle contient.

 - Note: CryptoKit ne fait pas de RSA : cette page utilise le framework **Security** (`SecKey`). Elle ne s'exécute que sur Mac.
 */
import Foundation
import Security

var erreur: Unmanaged<CFError>?

//: ## 1. La limite de RSA-OAEP (clé de 2 048 bits)
let attributs2048: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits as String: 2048]
let privee2048 = SecKeyCreateRandomKey(attributs2048 as CFDictionary, &erreur)!
let publique2048 = SecKeyCopyPublicKey(privee2048)!
for taille in [190, 191] {
    let donnees = Data(repeating: 0x41, count: taille)
    let resultat = SecKeyCreateEncryptedData(publique2048, .rsaEncryptionOAEPSHA256, donnees as CFData, &erreur)
    print("RSA-2048 OAEP, \(taille) octets :", resultat == nil ? "refusé" : "accepté (\((resultat! as Data).count) octets chiffrés)")
}

//: ## 2. L'enveloppe hybride en un seul appel (clé de Bob : RSA-3072)
let attributs3072: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits as String: 3072]
let bobPrivee = SecKeyCreateRandomKey(attributs3072 as CFDictionary, &erreur)!
let bobPublique = SecKeyCopyPublicKey(bobPrivee)!

let fichier = Data(repeating: 0x2E, count: 10_000)          // 10 000 octets : bien plus que la limite de RSA
let enveloppe = SecKeyCreateEncryptedData(bobPublique, .rsaEncryptionOAEPSHA256AESGCM, fichier as CFData, &erreur)! as Data
let ouvert = SecKeyCreateDecryptedData(bobPrivee, .rsaEncryptionOAEPSHA256AESGCM, enveloppe as CFData, &erreur)! as Data
print("Fichier : \(fichier.count) octets → enveloppe : \(enveloppe.count) octets")
print("Bob retrouve le fichier ?", ouvert == fichier)

//: ## 3. Ce que contient l'enveloppe
let surcout = enveloppe.count - fichier.count
print("Surcoût : \(surcout) octets = clé AES chiffrée en RSA (384) + tag GCM (16) ?", surcout == 384 + 16)

/*:
 - Experiment: Remplacez la clé de 3 072 bits par 4 096 bits : le surcoût passe à 512 + 16 octets.

 ## ✅ Résultats attendus et explications
 - **190 octets** → accepté (256 octets chiffrés) ; **191 octets** → refusé. *Pourquoi :* OAEP avec SHA-256 consomme 66 octets de la clé : 256 − 66 = 190. C'est la même limite qu'en Java (« Data must not be longer than 190 bytes »).
 - **Enveloppe** → 10 400 octets, et **Bob retrouve le fichier** : true. *Pourquoi :* Security tire une clé AES neuve, chiffre le fichier en AES-GCM, chiffre la clé AES en RSA-OAEP avec la clé publique de Bob, et colle le tout.
 - **Surcoût** → **400 octets = 384 + 16** : true. La clé AES chiffrée fait la taille de la clé RSA (3 072 bits = 384 octets) ; le tag GCM fait 16 octets. Le format est donc « clé chiffrée ‖ chiffré ‖ tag », sans nonce transmis : Apple utilise un nonce GCM nul, sans danger ici car la clé AES est neuve à chaque appel.

 **À retenir :** RSA ne chiffre jamais les données elles-mêmes, seulement une petite clé. C'est l'enveloppe du TP 4… en un appel. Mais ce format est propre à Apple : pour l'échanger avec Java ou OpenSSL, il faut le redécouper à la main.

 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Suivant ▶︎](@next)
 */
