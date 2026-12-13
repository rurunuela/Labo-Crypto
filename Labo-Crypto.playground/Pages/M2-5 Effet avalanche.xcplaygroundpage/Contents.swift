/*:
 [◀︎ Précédent](@previous) · [Sommaire](Sommaire)

 # Module 2 · 5 — L'effet avalanche
 **La question :** je change **un seul bit** du message. Combien de bits de l'empreinte SHA-256 changent ?

 **Ce que montre cette page :** les empreintes de « Bonjour labo » et de « Bonjour Labo » en grilles de 256 bits, la grille des bits qui ont changé, puis dix tirages au hasard.

 - Note: « l » s'écrit `0110 1100` et « L » `0100 1100` en binaire : les deux messages ne diffèrent que **d'un seul bit**.
 */
import CryptoKit
import Foundation

//: ## 1. Deux messages, un bit d'écart
let a = Data("Bonjour labo".utf8)
let b = Data("Bonjour Labo".utf8)
print("Bits différents entre les deux messages :", bitsDifferents(a, b))

//: ## 2. Leurs empreintes, en grilles de 16 × 16 bits
let empreinteA = Data(SHA256.hash(data: a))
let empreinteB = Data(SHA256.hash(data: b))
print("SHA-256(« Bonjour labo »)\n" + grilleBits(empreinteA) + "\n")
print("SHA-256(« Bonjour Labo »)\n" + grilleBits(empreinteB) + "\n")

//: ## 3. Les bits qui ont changé
print("Bits qui diffèrent (●)\n" + grilleDifferences(empreinteA, empreinteB) + "\n")
let changes = bitsDifferents(empreinteA, empreinteB)
print("\(changes) bits sur 256 ont changé, soit \(changes * 100 / 256) %")

//: ## 4. Dix tirages : on inverse un bit au hasard dans « Bonjour labo »
var historique: [Int] = []
for _ in 1...10 {
    let modifie = inverserUnBitAuHasard(a)
    let empreinteModifiee = Data(SHA256.hash(data: modifie))
    historique.append(bitsDifferents(empreinteA, empreinteModifiee))
}
print("Bits changés à chaque tirage :", historique)
print("Moyenne :", historique.reduce(0, +) / historique.count)

/*:
 - Experiment: Remplacez SHA-256 par `Insecure.MD5` dans la partie 4 (et 256 par 128). La moyenne tourne autour de 64 : la moitié, là aussi. L'effet avalanche ne suffit pas à rendre MD5 sûr.

 ## ✅ Résultats attendus et explications
 - **Bits différents entre les messages** → **1**.
 - **Bits changés dans l'empreinte** → **131 sur 256** (51 %). *Pourquoi :* une bonne fonction de hachage mélange tellement les bits qu'un seul bit d'entrée modifié change chaque bit de sortie avec une chance sur deux.
 - **Les dix tirages** → des valeurs entre 110 et 145 environ, et une moyenne proche de **128**.

 **À retenir**
 - Deux messages presque identiques ont des empreintes **sans aucun rapport**. On ne peut rien deviner du message à partir de l'empreinte, ni rapprocher deux empreintes « voisines ».
 - Même résultat que l'exercice 2 de l'atelier Java : 131.

 ---
 ### Équivalent Java (exercice 2 de l'atelier)
 ```java
 int n = 0;
 for (int i = 0; i < 32; i++) n += Integer.bitCount((a[i] ^ b[i]) & 0xFF);
 IO.println(n + " bits sur 256");   // 131
 ```

 [◀︎ Précédent](@previous) · [Sommaire](Sommaire)
 */
