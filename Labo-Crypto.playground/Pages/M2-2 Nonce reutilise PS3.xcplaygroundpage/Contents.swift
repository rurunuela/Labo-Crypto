/*:
 [◀︎ Précédent](@previous) · [Sommaire](Sommaire)

 # Module 2 · 2 — Le nonce réutilisé : l'erreur de la PS3
 **L'histoire :** pour empêcher les jeux pirates, la PlayStation 3 n'acceptait que les programmes **signés par Sony** en ECDSA. Fin décembre 2010, au Chaos Communication Congress de Berlin, le groupe fail0verflow montre que Sony utilisait **toujours le même nonce** (le nombre k à usage unique de chaque signature) : on peut donc retrouver **la clé privée de Sony** à partir de deux programmes signés. Le 3 janvier 2011, George Hotz la publie. N'importe qui peut alors signer n'importe quoi « au nom de Sony », et la clé publique, gravée dans les consoles, ne peut pas être changée.

 **Ce que montre cette page :** la même erreur, rejouée sur la courbe P-256. Le principe est le même quelle que soit la courbe.

 - Important: On ne montre **aucune formule**. Le calcul de l'attaque tient en deux lignes, dans `Sources/PS3.swift`, pour les curieux. Ce qui compte, c'est le constat : **un nonce réutilisé livre la clé privée**.

 ## Le scénario
 1. Le fabricant signe deux jeux **avec le même nonce**.
 2. L'attaquant ne dispose que d'informations **publiques** : les deux jeux, leurs deux signatures et la clé publique de la console.
 3. Il retrouve la clé privée, puis signe un **jeu pirate** que la console accepte.
 */
import CryptoKit
import Foundation

//: ## 1. La clé du fabricant, gardée secrète
let cleFabricant = P256.Signing.PrivateKey()
let clePubliqueConsole = cleFabricant.publicKey      // gravée dans chaque console
afficher("Clé publique de la console", clePubliqueConsole.rawRepresentation)

//: ## 2. L'erreur : deux jeux signés avec le MÊME nonce
let nonceFixe = Data(SHA256.hash(data: Data("nonce fixe".utf8)))   // toujours le même : c'est l'erreur
let jeu1 = Data("Jeu officiel n°1".utf8)
let jeu2 = Data("Jeu officiel n°2".utf8)
let signature1 = signerAvecNonceFixe(jeu1, cle: cleFabricant, nonce: nonceFixe)
let signature2 = signerAvecNonceFixe(jeu2, cle: cleFabricant, nonce: nonceFixe)

afficher("Signature du jeu 1", signature1.rawRepresentation)
afficher("Signature du jeu 2", signature2.rawRepresentation)
let valide1 = clePubliqueConsole.isValidSignature(signature1, for: jeu1)
let valide2 = clePubliqueConsole.isValidSignature(signature2, for: jeu2)
print("Les deux signatures sont valides ?", valide1 && valide2)

//: Regardez les **32 premiers octets** des deux signatures (la partie r) : ils sont **identiques**. C'est l'indice que l'attaquant cherche.
print("Même partie r dans les deux signatures ?", partieR(signature1) == partieR(signature2))

//: ## 3. L'attaque, avec des informations publiques seulement, puis le jeu pirate
let resultatAttaque = retrouverClePrivee(message1: jeu1, signature1: signature1, message2: jeu2, signature2: signature2)
if let cleRetrouvee = resultatAttaque {
    afficher("Clé privée retrouvée", cleRetrouvee.rawRepresentation)
    print("C'est bien la clé du fabricant ?", cleRetrouvee.rawRepresentation == cleFabricant.rawRepresentation)

    // 4. Le jeu pirate, signé avec la clé volée… et accepté par la console
    let jeuPirate = Data("Jeu pirate".utf8)
    let signaturePirate = try! cleRetrouvee.signature(for: jeuPirate)   // une signature CryptoKit normale
    print("La console accepte le jeu pirate ?", clePubliqueConsole.isValidSignature(signaturePirate, for: jeuPirate))
}

//: ## 5. Le contrôle : avec un nonce tiré au hasard, l'attaque échoue
let signatureA = try! cleFabricant.signature(for: jeu1)   // CryptoKit tire un nouveau nonce à chaque fois
let signatureB = try! cleFabricant.signature(for: jeu2)
print("Même partie r avec des nonces aléatoires ?", partieR(signatureA) == partieR(signatureB))
let attaqueAleatoire = retrouverClePrivee(message1: jeu1, signature1: signatureA, message2: jeu2, signature2: signatureB)
print("Clé retrouvée avec des nonces aléatoires ?", attaqueAleatoire != nil)

/*:
 - Experiment: Remplacez `nonceFixe` par **deux nonces différents** pour les jeux 1 et 2 (par exemple deux phrases différentes). L'attaque ne trouve plus rien.

 ## ✅ Résultats attendus et explications
 - **Les deux signatures sont valides ?** → **true**. *Pourquoi :* l'erreur de Sony ne se voit pas à la vérification. Les signatures sont parfaitement conformes : c'est ce qui la rend si dangereuse.
 - **Même partie r ?** → **true**. *Pourquoi :* r ne dépend que du nonce. Même nonce, même r : l'erreur est visible par **n'importe qui** qui compare deux signatures.
 - **C'est bien la clé du fabricant ?** → **true**. *Pourquoi :* avec deux signatures qui partagent le même nonce, deux équations suffisent à retrouver le nonce, puis la clé privée.
 - **La console accepte le jeu pirate ?** → **true**. *Pourquoi :* la signature pirate est faite avec la vraie clé privée. Pour la console, elle est indiscernable d'une signature du fabricant.
 - **Avec des nonces aléatoires** → **false** et **false**. *Pourquoi :* chaque signature a son propre nonce, les parties r diffèrent et le calcul ne s'applique plus.

 **À retenir**
 - En ECDSA, le nonce doit être **unique et imprévisible** à chaque signature. Le réutiliser, ou le rendre prévisible, livre la clé privée.
 - C'est l'une des raisons de la conception d'**Ed25519**, dont le nonce est calculé à partir de la clé et du message, sans dépendre d'un générateur d'aléa. La RFC 6979 apporte la même protection à ECDSA.
 - Le lien avec le module 1 : **encore une affaire de hasard**.

 ---
 ### Équivalent Java
 Java, comme CryptoKit, **ne permet pas de choisir le nonce** d'une signature ECDSA : chaque appel tire un nouveau nonce, ce qui rend l'erreur de Sony impossible avec l'API standard.
 ```java
 Signature ecdsa = Signature.getInstance("SHA256withECDSA");   // nonce aléatoire à chaque signature
 ```
 ### Équivalent OpenSSL
 ```bash
 # Deux signatures du même fichier : elles diffèrent, car le nonce change
 openssl dgst -sha256 -sign ec.pem -out sig1.sig document.txt
 openssl dgst -sha256 -sign ec.pem -out sig2.sig document.txt
 cmp sig1.sig sig2.sig || echo "différentes : nonces différents"
 ```

 [◀︎ Précédent](@previous) · [Sommaire](Sommaire)
 */
