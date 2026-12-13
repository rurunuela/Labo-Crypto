/*:
 [◀︎ Précédent](@previous) · [Sommaire](Sommaire)

 # Module 2 · 3 — Deux messages différents, même empreinte MD5
 **La question :** une fonction de hachage est censée rendre impossible de trouver deux messages qui ont la même empreinte (une **collision**). Est-ce encore vrai pour MD5 ?

 **Ce que montre cette page :** deux messages de 128 octets, publiés en 2005 par Xiaoyun Wang et Hongbo Yu. Ils ne diffèrent que de quelques octets… et ont exactement la même empreinte MD5.

 - Important: C'est exactement ce type de collision qui a permis de fabriquer le **faux certificat d'autorité de 2008**. Une signature porte sur une empreinte : si deux documents ont la même empreinte, la signature de l'un vaut pour l'autre.
 */
import CryptoKit
import Foundation

//: ## 1. Les deux messages (128 octets chacun)
let messageA = Data(hexa: "d131dd02c5e6eec4693d9a0698aff95c2fcab58712467eab4004583eb8fb7f8955ad340609f4b30283e488832571415a085125e8f7cdc99fd91dbdf280373c5bd8823e3156348f5bae6dacd436c919c6dd53e2b487da03fd02396306d248cda0e99f33420f577ee8ce54b67080a80d1ec69821bcb6a8839396f9652b6ff72a70")
let messageB = Data(hexa: "d131dd02c5e6eec4693d9a0698aff95c2fcab50712467eab4004583eb8fb7f8955ad340609f4b30283e4888325f1415a085125e8f7cdc99fd91dbd7280373c5bd8823e3156348f5bae6dacd436c919c6dd53e23487da03fd02396306d248cda0e99f33420f577ee8ce54b67080280d1ec69821bcb6a8839396f965ab6ff72a70")

print("Les deux messages sont différents ?", messageA != messageB)
let positions = (0..<messageA.count).filter { messageA[$0] != messageB[$0] }
print("Octets qui diffèrent :", positions.count, "aux positions", positions)

//: ## 2. Leur empreinte MD5 : identique
let md5A = Data(Insecure.MD5.hash(data: messageA))
let md5B = Data(Insecure.MD5.hash(data: messageB))
afficher("MD5(A)", md5A)
afficher("MD5(B)", md5B)
print("Même empreinte MD5 ?", md5A == md5B)

//: ## 3. Leur empreinte SHA-256 : différente
let sha256A = Data(SHA256.hash(data: messageA))
let sha256B = Data(SHA256.hash(data: messageB))
afficher("SHA-256(A)", sha256A)
afficher("SHA-256(B)", sha256B)
print("Même empreinte SHA-256 ?", sha256A == sha256B)

//: ## 4. On ajoute la même suite aux deux messages : la collision tient toujours
let suite = Data(" · document signé par l'autorité".utf8)
let md5ASuite = Data(Insecure.MD5.hash(data: messageA + suite))
let md5BSuite = Data(Insecure.MD5.hash(data: messageB + suite))
print("Toujours la même empreinte MD5 après ajout ?", md5ASuite == md5BSuite)

/*:
 - Experiment: Changez **un seul octet** de `messageB` (par exemple le premier, `d1` en `d0`). La collision disparaît : les deux empreintes MD5 n'ont plus rien à voir.

 ## ✅ Résultats attendus et explications
 - **Différents ?** → **true**, et **6 octets** diffèrent (positions 19, 45, 59, 83, 109 et 123). *Pourquoi :* les différences sont choisies avec une précision extrême : c'est tout le travail de l'attaque.
 - **Même empreinte MD5 ?** → **true** : `79054025255fb1a26e4bc422aef54eb4` pour les deux. *Pourquoi :* MD5 a perdu sa résistance aux collisions.
 - **Même empreinte SHA-256 ?** → **false**. *Pourquoi :* ces messages sont fabriqués pour MD5 seulement. Aucune collision SHA-256 n'est connue.
 - **Après l'ajout de la même suite ?** → **true**. *Pourquoi :* MD5 traite le message par blocs ; une fois les deux « états internes » identiques, tout ce qu'on ajoute derrière donne la même empreinte. C'est ce qui permet de construire de vrais documents qui collisionnent, comme les certificats de 2008.

 **À retenir**
 - Une collision n'est pas une curiosité : elle permet de **transférer une signature** d'un document à un autre.
 - `Insecure.MD5` : même CryptoKit range MD5 dans un espace de noms appelé **« Insecure »**. MD5 ne sert plus que pour la compatibilité, jamais pour la sécurité.

 ---
 ### Équivalent OpenSSL
 ```bash
 printf 'd131dd02…' | xxd -r -p | openssl dgst -md5      # même résultat pour A et B
 printf 'd131dd02…' | xxd -r -p | openssl dgst -sha256   # résultats différents
 ```
 ### Équivalent Java
 ```java
 byte[] a = HexFormat.of().parseHex("d131dd02…");
 MessageDigest.getInstance("MD5").digest(a);       // 79054025… pour A et pour B
 ```

 [◀︎ Précédent](@previous) · [Sommaire](Sommaire)
 */
