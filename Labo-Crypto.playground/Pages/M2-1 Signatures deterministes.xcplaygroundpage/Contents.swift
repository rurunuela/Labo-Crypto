/*:
 [◀︎ Précédent](@previous) · [Sommaire](Sommaire)

 # Module 2 · 1 — Signatures déterministes ?
 **Question :** si je signe **deux fois le même document** avec la même clé, est-ce que j'obtiens **la même signature** ?

 **À retenir :** ça dépend de l'algorithme… et parfois de l'implémentation. Mais dans tous les cas, **toutes les signatures restent valides**. Ce qui compte pour la sécurité, c'est que l'aléa interne de la signature soit **bien géré**.

 ## Ce qu'on teste sur cette page
 - **Ed25519** (`Curve25519.Signing`) : la norme (RFC 8032) le veut **déterministe**. Java et OpenSSL donnent toujours la même signature. **CryptoKit, lui, ajoute de l'aléa**, et Apple le documente : testé sur Mac le 7 novembre 2026, ses deux signatures diffèrent.
 - **ECDSA sur P-256** (`P256.Signing`) : chaque signature utilise un nombre secret à usage unique, noté k. Il est le plus souvent **tiré au hasard**, mais la RFC 6979 permet aussi de le calculer de façon déterministe.
 - **RSA-PSS** (framework Security) : la signature utilise un **sel aléatoire**, et change donc à chaque fois.

 ## Pourquoi c'est important
 - Important: Avec ECDSA, si le nombre k est **réutilisé** ou **prévisible**, la **clé privée se retrouve par calcul**. C'est ce qui est arrivé à Sony avec la PlayStation 3 en 2010 : k était constant, et la clé de signature de la console a été retrouvée.
 - Ed25519 a été conçu pour **supprimer ce risque** : le nombre interne est calculé à partir de la clé et du message, sans dépendre d'un générateur d'aléa.
 - Certaines implémentations récentes ajoutent malgré tout un peu d'aléa (on parle de signatures « durcies »), pour résister aux attaques par fautes matérielles. Le résultat reste une signature parfaitement valide.
 */
import CryptoKit
import Foundation
import Security

let document = Data("Compte rendu : budget validé".utf8)

//: ## 1. Ed25519 (CryptoKit)
let cleEd25519 = Curve25519.Signing.PrivateKey()
let edA = try! cleEd25519.signature(for: document)
let edB = try! cleEd25519.signature(for: document)
afficher("Ed25519, 1re signature", edA)
afficher("Ed25519, 2e signature ", edB)
let edIdentiques = edA == edB
let edValides = cleEd25519.publicKey.isValidSignature(edA, for: document) && cleEd25519.publicKey.isValidSignature(edB, for: document)
print("Ed25519 : identiques ? \(edIdentiques) — toutes deux valides ? \(edValides)")

//: ## 2. ECDSA sur P-256 (CryptoKit)
let cleP256 = P256.Signing.PrivateKey()
let p256A = try! cleP256.signature(for: document)
let p256B = try! cleP256.signature(for: document)
// rawRepresentation : la signature sous forme brute, soit deux nombres r et s de 32 octets chacun.
afficher("ECDSA P-256, 1re signature", p256A.rawRepresentation)
afficher("ECDSA P-256, 2e signature ", p256B.rawRepresentation)
let p256Identiques = p256A.rawRepresentation == p256B.rawRepresentation
let p256Valides = cleP256.publicKey.isValidSignature(p256A, for: document) && cleP256.publicKey.isValidSignature(p256B, for: document)
print("ECDSA P-256 : identiques ? \(p256Identiques) — toutes deux valides ? \(p256Valides)")

//: ## 3. RSA-PSS (framework Security)
//: CryptoKit ne gère pas RSA : on utilise le framework Security, avec l'algorithme `rsaSignatureMessagePSSSHA256` (PSS, SHA-256).
let attributs: [String: Any] = [
    kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
    kSecAttrKeySizeInBits as String: 2048
]
var erreur: Unmanaged<CFError>?
let algorithmePSS = SecKeyAlgorithm.rsaSignatureMessagePSSSHA256
if let priveeRSA = SecKeyCreateRandomKey(attributs as CFDictionary, &erreur),
   let publiqueRSA = SecKeyCopyPublicKey(priveeRSA),
   let pssA = SecKeyCreateSignature(priveeRSA, algorithmePSS, document as CFData, &erreur) as Data?,
   let pssB = SecKeyCreateSignature(priveeRSA, algorithmePSS, document as CFData, &erreur) as Data? {
    afficher("RSA-PSS, 1re signature", pssA)
    afficher("RSA-PSS, 2e signature ", pssB)
    let pssValideA = SecKeyVerifySignature(publiqueRSA, algorithmePSS, document as CFData, pssA as CFData, &erreur)
    let pssValideB = SecKeyVerifySignature(publiqueRSA, algorithmePSS, document as CFData, pssB as CFData, &erreur)
    print("RSA-PSS : identiques ? \(pssA == pssB) — toutes deux valides ? \(pssValideA && pssValideB)")
}

/*:
 - Experiment: Signez maintenant **deux documents différents** avec Ed25519. Les signatures diffèrent évidemment : le déterminisme ne vaut que pour un **même** document et une **même** clé.

 ## ✅ Résultats attendus et explications
 - **Ed25519, identiques ?** → **false avec CryptoKit** (constaté sur Mac le 7 novembre 2026). *Pourquoi :* CryptoKit produit des signatures **durcies** : il mélange un peu d'aléa au calcul. Apple l'indique dans sa documentation : ce n'est pas exigé par la RFC 8032, mais cela protège contre les **attaques par canaux auxiliaires** (déduire la clé en observant le temps de calcul, la consommation électrique…). La norme (RFC 8032) est déterministe, et Java, OpenSSL et swift-crypto sous Linux donnent bien deux signatures **identiques**. Les deux façons de faire sont compatibles : n'importe quel vérificateur Ed25519 accepte les deux.
 - **Ed25519, valides ?** → **true**. *Pourquoi :* la vérification ne dépend pas de la façon dont la signature a été produite.
 - **ECDSA P-256, identiques ?** → **false** (constaté). *Pourquoi :* CryptoKit tire k au hasard, comme la plupart des implémentations. Ce serait `true` avec une implémentation déterministe (RFC 6979).
 - **ECDSA P-256, valides ?** → **true**.
 - **RSA-PSS, identiques ?** → **false**. *Pourquoi :* PSS ajoute un sel aléatoire à chaque signature, par conception.
 - **RSA-PSS, valides ?** → **true**.
 - **Tailles** → Ed25519 : **64 octets** ; ECDSA P-256 : **64 octets** en forme brute (r et s), et **70 à 72 octets** en DER avec OpenSSL ou Java (la taille varie d'une signature à l'autre) ; RSA-2048 : **256 octets**.

 **Décision pour la formation**
 - La démonstration « RSA-PSS et ECDSA changent, Ed25519 reste identique » se fait **en TP, avec OpenSSL** (`cmp` sur deux fichiers .sig).
 - Le constat CryptoKit devient un **point d'intérêt** du module 2 : *même algorithme, deux implémentations, deux comportements, et des signatures toutes valides*.

 ---
 ### Équivalent Java (pour l'atelier 2)
 ```java
 import java.security.Signature;   // obligatoire en JDK 25

 // Ed25519 : déterministe en Java
 Signature ed = Signature.getInstance("Ed25519");

 // ECDSA sur P-256 : k tiré au hasard
 Signature ecdsa = Signature.getInstance("SHA256withECDSA");

 // RSA-PSS : sel aléatoire
 Signature pss = Signature.getInstance("RSASSA-PSS");
 pss.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
 ```
 ### Équivalent OpenSSL
 ```bash
 # Ed25519, deux fois : comparer les deux fichiers .sig
 openssl pkeyutl -sign -inkey ed.pem -rawin -in document.txt -out sig1.sig
 openssl pkeyutl -sign -inkey ed.pem -rawin -in document.txt -out sig2.sig
 cmp sig1.sig sig2.sig && echo "identiques"
 ```

 [◀︎ Précédent](@previous) · [Sommaire](Sommaire)
 */
