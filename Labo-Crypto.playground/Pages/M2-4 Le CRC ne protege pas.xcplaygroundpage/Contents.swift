/*:
 [◀︎ Précédent](@previous) · [Sommaire](Sommaire)

 # Module 2 · 4 — Le CRC ne protège pas contre un attaquant
 **La question :** un CRC détecte très bien les erreurs de transmission. Protège-t-il aussi contre une modification volontaire ?

 **Ce que montre cette page :**
 1. le CRC-32 de « Bonjour labo », le même qu'en Java et qu'avec zlib ;
 2. un attaquant modifie un ordre de virement et **recalcule simplement le CRC** : la vérification passe ;
 3. deux messages différents qui ont le même CRC-32, trouvés **en moins d'une seconde**, par simple tirage au hasard.

 - Important: Le CRC est fait pour les **accidents**. Il n'a pas de clé, et ses 32 bits ne résistent pas au paradoxe des anniversaires.
 */
import CryptoKit
import Foundation

//: ## 1. Le CRC-32, le même partout
let bonjour = Data("Bonjour labo".utf8)
print("CRC-32(« Bonjour labo ») =", crc32Hex(bonjour))

//: ## 2. L'attaquant modifie le message, puis recalcule le CRC
let ordre = Data("Virement de 100 euros vers le compte de Bob".utf8)
let crcEnvoye = crc32(ordre)
print("Ordre envoyé :", String(decoding: ordre, as: UTF8.self), "· CRC", crc32Hex(ordre))

let ordreModifie = Data("Virement de 900 euros vers le compte de Eve".utf8)
let crcRecalcule = crc32(ordreModifie)                // aucune clé n'est nécessaire
print("Ordre reçu :  ", String(decoding: ordreModifie, as: UTF8.self), "· CRC", crc32Hex(ordreModifie))

let detecteAvecCRCOrigine = crc32(ordreModifie) != crcEnvoye
print("Avec le CRC d'origine, la modification serait détectée ?", detecteAvecCRCOrigine)
let verificationRecepteur = crc32(ordreModifie) == crcRecalcule
print("Avec le CRC recalculé par l'attaquant, le récepteur trouve tout correct ?", verificationRecepteur)

//: ## 3. Une collision CRC-32, par tirage au hasard
let debut = Date()
let (collision1, collision2, essais) = chercherCollisionCRC32()
let duree = Date().timeIntervalSince(debut)
afficher("Message 1", collision1)
afficher("Message 2", collision2)
print("CRC-32 :", crc32Hex(collision1), "et", crc32Hex(collision2))
print("Trouvé en", essais, "essais et", String(format: "%.2f", duree), "seconde(s)")

/*:
 - Experiment: Relancez la page plusieurs fois. Le nombre d'essais varie, mais il tourne autour de **77 000** (souvent entre 30 000 et 150 000).

 ## ✅ Résultats attendus et explications
 - **CRC-32(« Bonjour labo »)** → `e051e012`. *Pourquoi :* c'est le CRC-32 standard, le même que `java.util.zip.CRC32` et zlib (et `cksum -a crc32b` avec coreutils 9.6 ou plus).
 - **Avec le CRC d'origine, détectée ?** → **true**. *Pourquoi :* contre une erreur, ou si personne ne touche au CRC, il fait très bien son travail.
 - **Avec le CRC recalculé, tout correct ?** → **true**. *Pourquoi :* le CRC n'a pas de clé. L'attaquant recalcule le CRC du message modifié et l'envoie avec : rien ne trahit la modification.
 - **La collision** → deux messages de 8 octets différents, avec le même CRC-32, en général en **moins d'une seconde**. *Pourquoi :* il n'y a que 2³² valeurs de CRC possibles ; par le paradoxe des anniversaires, une collision apparaît après environ 2¹⁶ essais, soit quelques dizaines de milliers.
 - **Avec SHA-256**, il faudrait environ 2¹²⁸ essais : hors de portée de toutes les machines de la planète.

 **À retenir**
 - Contre une erreur : un CRC suffit. Contre un attaquant : il faut une clé (HMAC) ou une signature.
 - Le WEP, le Wi-Fi des débuts, protégeait ses paquets avec un CRC-32. On sait comment ça s'est terminé.

 ---
 ### Équivalent Java (bonus de l'atelier 2)
 ```java
 CRC32 crc = new CRC32();
 crc.update("Bonjour labo".getBytes(StandardCharsets.UTF_8));
 IO.println(Long.toHexString(crc.getValue()));   // e051e012
 ```

 [◀︎ Précédent](@previous) · [Sommaire](Sommaire)
 */
