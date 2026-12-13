/*:
 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Suivant ▶︎](@next)

 # Module 3 · 3 — Le nonce GCM réutilisé
 **La question :** que se passe-t-il si l'on chiffre deux messages avec **la même clé et le même nonce** ?

 **Ce que montre cette page :**
 1. deux messages chiffrés en AES-GCM avec le même nonce : les deux chiffrés sont **valides** ;
 2. le XOR des deux chiffrés est **égal** au XOR des deux clairs : la clé a disparu du calcul ;
 3. un attaquant qui connaît le premier message **lit le second**, sans la clé ;
 4. contrôle : avec deux nonces différents, l'attaque ne donne que du charabia.

 - Important: C'est la même famille d'erreur que la PS3 au module 2 : un nombre « à usage unique » utilisé deux fois. En GCM, la réutilisation permet **en plus** de fabriquer de faux messages acceptés (la clé de calcul du tag fuit). Cette page ne montre que la fuite du contenu.
 */
import CryptoKit
import Foundation

let cle = SymmetricKey(size: .bits128)
let memeNonce = AES.GCM.Nonce()

// Deux messages de même longueur (27 octets).
let message1 = Data("Virement de 100 euros a Bob".utf8)
let message2 = Data("Le code du coffre est 4729!".utf8)

//: ## 1. Deux chiffrements avec le même nonce
let boite1 = try! AES.GCM.seal(message1, using: cle, nonce: memeNonce)
let boite2 = try! AES.GCM.seal(message2, using: cle, nonce: memeNonce)
afficher("Chiffré 1", boite1.ciphertext)
afficher("Chiffré 2", boite2.ciphertext)
let lesDeuxValides = (try? AES.GCM.open(boite1, using: cle)) != nil && (try? AES.GCM.open(boite2, using: cle)) != nil
print("Les deux chiffrés sont valides ?", lesDeuxValides)

//: ## 2. Le XOR des chiffrés égale le XOR des clairs
let xorChiffres = xor(boite1.ciphertext, boite2.ciphertext)
let xorClairs = xor(message1, message2)
print("XOR des chiffrés == XOR des clairs ?", xorChiffres == xorClairs)

//: ## 3. L'attaquant connaît le message 1 (un ordre de virement type). Il lit le message 2.
let retrouve = xor(xorChiffres, message1)
print("Message 2 retrouvé sans la clé :", String(decoding: retrouve, as: UTF8.self))

//: ## 4. Contrôle : deux nonces différents
let boite3 = try! AES.GCM.seal(message2, using: cle)          // nouveau nonce, tiré par seal
let tentative = xor(xor(boite1.ciphertext, boite3.ciphertext), message1)
print("Avec deux nonces différents, l'attaque donne :", tentative.hex)
print("Est-ce le message 2 ?", tentative == message2)

/*:
 - Experiment: Relancez la page : la clé et le nonce changent, mais l'attaque réussit à chaque fois. Raccourcissez le message 1 : l'attaquant ne lit plus que le début du message 2, sur la longueur qu'il connaît.

 ## ✅ Résultats attendus et explications
 - **Les deux chiffrés sont valides ?** → **true**. *Pourquoi :* rien n'empêche techniquement de réutiliser un nonce ; l'erreur est silencieuse.
 - **XOR des chiffrés == XOR des clairs ?** → **true**. *Pourquoi :* GCM chiffre comme CTR : chiffré = clair XOR flot, et le flot ne dépend que de la clé et du nonce. Même nonce, même flot : il s'annule dans le XOR.
 - **Message 2 retrouvé** → « Le code du coffre est 4729! ». *Pourquoi :* (clair 1 XOR clair 2) XOR clair 1 = clair 2. Connaître un seul message suffit pour lire tous ceux qui partagent son nonce.
 - **Avec deux nonces différents** → des octets sans signification, et **false**. *Pourquoi :* les flots sont différents et ne s'annulent plus.

 **Dans la vraie vie :** en 2016, une étude a trouvé 184 serveurs HTTPS qui répétaient leurs nonces GCM (Böck et al., « Nonce-Disrespecting Adversaries »).
 **Les parades :** laisser la bibliothèque tirer le nonce (comme `seal` sans paramètre `nonce`), utiliser un compteur, ou choisir AES-GCM-SIV (RFC 8452), conçu pour résister à un nonce répété.

 ---
 ### Équivalent Java (atelier 3, bonus 6)
 Java refuse la réutilisation **sur le même objet** `Cipher` (« Cannot reuse iv for GCM encryption »), mais l'accepte avec un **nouvel objet** : la protection n'est que partielle.

 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Suivant ▶︎](@next)
 */
