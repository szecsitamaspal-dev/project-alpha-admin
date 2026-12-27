# Project-Alpha Admin Panel v2.0

A böngészős adminisztrációs felület nyilvános belépő- és regisztrációs oldallal, de zárt kezelőpanellel. A regisztrációhoz nem kell meghívókód. Csak a Tulajdonos jóváhagyásával válik a fiók aktívvá.

## Első helyi indítás (Windows)
1. Telepítsd a Node.js 24 LTS verzióját (https://nodejs.org/).
2. Csomagold ki a ZIP-et; a package.json mellett nyiss PowerShellt.
3. Másold az alapbeállításokat:
   ```powershell
   Copy-Item .env.example .env
   notepad .env
   ```
4. A megnyitott fájlba írd a saját OWNER_USERNAME és OWNER_PASSWORD értékeidet. A felhasználónév 3–24 angol betű, szám, aláhúzás vagy kötőjel; a jelszó legalább 12 karakter, legfeljebb 256 bájt. Válassz egyedi, hosszú jelszót.
5. Indítás:
   ```powershell
   npm ci
   npm start
   ```
6. Nyisd meg a böngészőben: http://localhost:3000
7. Lépj be a saját tulajdonosi fiókoddal.

A helyi szerver csak a 127.0.0.1 címen figyel, és SQLite-adatbázist használ a data/alpha-v2.sqlite fájlban. Új adatbázisba hozza létre a tulajdonosi fiókot; a korábbi v1.0 SQLite-adatbázis nem importálódik. A .env módosítása már létező fiók jelszavát nem állítja át. Az első indítás után ne oszd meg a fájlt vagy az adatbázist.

## Fiók jóváhagyása
1. A jelentkező a weboldal Regisztráció linkjén létrehozza saját fiókját.
2. A fiók függőben marad, nem kap rangot, és nem léphet be.
3. Jelentkezz be Tulajdonosként, nyisd meg a Regisztrációs kérelmek menüpontot.
4. Válassz rangot, majd Jóváhagyás vagy Elutasítás.
5. A jóváhagyott tag a saját jelszavával be tud lépni.

A letiltott vagy elutasított tag nem jelentkezhet be. Az elutasítás végleges ebben a verzióban adott felhasználónévre. A tulajdonosi rang nem osztható ki vagy módosítható a felületen.

## Rangok
Tulajdonos, Fejlesztő, Contributor, Director, Szuperadmin, Főadmin, Admin 5, Admin 4, Admin 3, Admin 2, Admin 1.

- Minden jóváhagyott tag: áttekintés és jóváhagyott fiókok listája.
- Szuperadmin és afeletti rangok: adminnapló (a függő és elutasított kérelmekhez kapcsolódó naplóbejegyzések csak a Tulajdonosnak láthatók).
- Tulajdonos: kérelmek elbírálása, rangkiosztás, rangmódosítás, letiltás, visszaaktiválás és teljes napló.
- A rangok külön engedélyeinek részletes konfigurálása még nincs beépítve.

## GitHub + Render (ajánlott: Blueprint)

A program elő van készítve online futtatásra, de nincs automatikusan telepítve.

A GitHub-repozitóriumban a ZIP **kicsomagolt tartalma** legyen: package.json, package-lock.json, server.js, db.js, render.yaml, public/ és test/ mappák, README.md, .gitignore, .env.example. Ne magát a ZIP-et töltsd fel! Ha már feltöltötted a v1-et, cseréld a fájlokat a v2-re (a régi public/index.html törölhető). A .env, data/ és node_modules/ ne kerüljenek fel. A forráskód lehet nyilvános, de akkor mindenki láthatja azt; a privát repo továbbra is ajánlott.

1. Render Dashboard → New → Blueprint. Ha korábban a Web Service létrehozását nyitottad meg, menj vissza a főoldalra.
2. Válaszd a GitHub project-alpha-admin repót.
3. A render.yaml egy Node.js webszolgáltatást és PostgreSQL-adatbázist ír le. A webszolgáltatás automatikusan megkapja az adatbázis belső kapcsolati URL-jét.
4. Add meg a saját OWNER_USERNAME és OWNER_PASSWORD beállításaidat a Render felületén. Ne írd bele a GitHub fájlokba vagy chatbe.
5. Ellenőrizd a kiválasztott csomagokat és költségeket, mielőtt jóváhagyod a telepítést. Az alap Blueprint ingyenes webszolgáltatást és fizetős basic-256mb PostgreSQL-adatbázist kér a tartós adatmegőrzéshez. Nem indítunk automatikusan fizetős szolgáltatást. Ha csak ingyenesen próbálod ki, átmenetileg használható a Render ingyenes PostgreSQL-je, de 30 nap után lejár; ne tárolj rajta hosszú távon fontos adatokat.
6. Sikeres deploy után a Render megjelenít egy https://...onrender.com címet. Ezt adhatod a jelentkezőknek. A jelszó és jóváhagyás védi a panelt, nem a webcím titkossága.
7. Ellenőrizd a /health útvonalat, majd lépj be, és tesztelj egy külön jelentkezői fiókot.

Kézi Render telepítéshez: előbb legyen PostgreSQL-adatbázis ugyanabban a régióban és workspace-ben. New Web Service → Node → Build Command: npm ci --omit=dev → Start Command: npm start. Környezeti változók: NODE_ENV=production, NODE_VERSION=24.24.0, DATABASE_URL (belső DB URL), OWNER_USERNAME és OWNER_PASSWORD. Ne használj éles környezetben SQLite-ot. A Render automatikus RENDER_EXTERNAL_URL változóját használjuk eredetellenőrzéshez; saját domain esetén állíts APP_ORIGIN=https://sajat-domain.hu értéket, és csak azon a címen használd.

Render dokumentáció:
- https://render.com/docs/blueprint-spec
- https://render.com/docs/free
- https://render.com/docs/postgresql

## Védelem és ellenőrzés
- A jelszó sózott scrypt hash-ként kerül tárolásra.
- Véletlen, adatbázisban hash-elt munkamenet-azonosító, 8 órás lejárat, HttpOnly/SameSite=Strict cookie, élesben Secure és HTTPS.
- Az állapotváltoztatások pontos eredet- és egyedi fejléc-ellenőrzéssel védettek (CSRF); nincs cross-origin API hozzáférés.
- A fiók állapota és jogosultsága minden védett API-kérésnél az adatbázisból ellenőrződik. A panel HTML csak aktív fióknak adható ki.
- A jóváhagyás, rangmódosítás és naplózás tranzakcióban történik. Letiltás / rangváltás visszavonja a meglévő munkameneteket.
- Paraméterezett SQL, kimeneti szövegkezelés, CSP, bejelentkezési/regisztrációs próbálkozáskorlát.
- A próbálkozáskorlát helyi memóriás; a Render proxy miatt a hálózati limit több embert egy csoportként kezelhet. Nagyobb terhelésre külön perzisztens rate limiter szükséges.
- PostgreSQL-adatbázis élesben kötelező. Gondoskodj mentésekről, monitorozásról és időszakos függőségfrissítésről. Ne tekintsd teljes körű, auditált éles biztonsági megoldásnak.
- Nem része még: 2FA, biztonságos jelszó-visszaállítás, e-mail-ellenőrzés, automatikus mentés vagy régi adatbázis migráció.

Tesztek futtatása: `npm test`. A teszt ideiglenes helyi adatbázist használ, nem módosítja a valódi fiókjaidat.
