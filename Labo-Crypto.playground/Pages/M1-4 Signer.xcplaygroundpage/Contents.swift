/*:
 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Suivant ▶︎](@next)

 # 4 · Signer et vérifier — l'authenticité
 **Question :** comment prouver qu'un document vient bien de moi, et qu'il n'a pas été modifié ?

 **À retenir :** on **signe avec la clé privée** et on **vérifie avec la clé publique**. Seul le détenteur de la clé privée peut signer ; tout le monde peut vérifier. C'est ce qui apporte l'**authenticité** et la **non-répudiation**.

 ## Ce qu'on utilise sur cette page
 - `Curve25519.Signing.PrivateKey()` : génère une paire de clés **Ed25519**. La clé publique est accessible par `.publicKey`.
 - `signature(for:)` : signe un document avec la clé privée. Le résultat fait 64 octets.
 - `isValidSignature(_:for:)` : vérifie une signature avec la clé publique et renvoie `true` ou `false`.
 - Note: Dans CryptoKit, `Curve25519` regroupe **deux outils** sur la même courbe : `Curve25519.Signing` (Ed25519) pour **signer**, et `Curve25519.KeyAgreement` (X25519) pour **échanger une clé** (page suivante). Leurs clés sont de types différents : on ne peut pas signer avec une clé d'échange. C'est la règle « une paire de clés par usage ».
 */
import CryptoKit
import Foundation

// Une paire de clés de signature Ed25519.
let cleSignature = Curve25519.Signing.PrivateKey()
let document = Data("Compte rendu : budget validé".utf8)

//: ## Signer avec la clé privée
let signature = try! cleSignature.signature(for: document)
afficher("Signature", signature)

//: ## Vérifier avec la clé publique
//: Le destinataire n'a besoin que de la clé **publique**, du document et de la signature.
let valide = cleSignature.publicKey.isValidSignature(signature, for: document)
print("Document original : signature valide ?", valide)

let documentModifie = Data("Compte rendu : budget refusé".utf8)
let valideModifie = cleSignature.publicKey.isValidSignature(signature, for: documentModifie)
print("Document modifié  : signature valide ?", valideModifie)

/*:
 - Experiment: Générez une **deuxième** paire de clés et vérifiez la signature avec sa clé publique : le résultat est `false`. Une signature est liée à **une** clé précise.

 ## ✅ Résultats attendus et explications
 - **Signature** → **64 octets**. *Pourquoi :* c'est la taille fixe d'une signature Ed25519.
 - **Document original** → **true**. *Pourquoi :* la signature correspond au document et à la clé publique.
 - **Document modifié** → **false**. *Pourquoi :* la signature porte sur le contenu exact du document ; une modification la rend invalide.

 **Remarques**
 - Note: Une signature Ed25519 est-elle toujours la même pour un même document ? La question est traitée au **module 2**, page [M2-1 · Signatures déterministes ?](M2-1%20Signatures%20deterministes).
 - RSA-PSS est, lui, **toujours** non déterministe, puisqu'il utilise un sel aléatoire (module 2).
 - Ed25519 **signe** uniquement : il ne sait pas chiffrer. Pour chiffrer avec des courbes elliptiques, on échange d'abord une clé (X25519), puis on chiffre en symétrique (module 4).

 ---
 ### Équivalent Java (atelier 1, exercice 3)
 ```java
 import java.security.Signature;   // obligatoire en JDK 25 : « Signature » existe en double dans java.base

 KeyPair paire = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
 Signature signeur = Signature.getInstance("Ed25519");
 signeur.initSign(paire.getPrivate());
 signeur.update(document);
 byte[] signature = signeur.sign();                    // 64 octets

 Signature verificateur = Signature.getInstance("Ed25519");
 verificateur.initVerify(paire.getPublic());
 verificateur.update(document);
 boolean valide = verificateur.verify(signature);
 ```
 ### Équivalent OpenSSL (TP 1, étape 5)
 ```bash
 openssl pkeyutl -sign -inkey signature.pem -rawin -in document.txt -out document.sig
 openssl pkeyutl -verify -pubin -inkey signature_pub.pem -rawin -in document.txt -sigfile document.sig
 ```

 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Suivant ▶︎](@next)
 */
