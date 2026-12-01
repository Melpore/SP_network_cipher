  ![banner](./readme-images/banner.jpeg)


This is a password-based, authenticated encryption program built on a wide-block substitution–permutation network.  Password-based means the key is made from the pass codes you choose.  Authenticated means the program can tell if a pass code is wrong or the message has been changed.  Wide-block means the whole message is encrypted as one big block, rather than in small blocks.  The cipher uses a symmetric key- so the same key is used for encryption and decryption.  
The cipher contains a Vigenere cipher, Hill cipher, column transposition, chain addition, ADFGVX-type array cipher and other permutation ciphers.

**Version 2** (`SP_network_cipher_v2.py`) is a stronger version of the cipher.  It adds a keyed substitution, a Playfair cipher and an Enigma-style rotor cipher, makes the 2D array and the Hill matrix secret, mixes two kinds of addition, stretches the pass codes, hides the length of the message and can encrypt text files.  Everything that is new for version 2 is marked below.  Version 2 can decrypt messages made with version 1 (`SP_network_cipher.py`), but version 1 cannot decrypt messages made with version 2.

![plain-to-cipher-text](./readme-images/plain-to-cipher-text.gif)

Up to 10,000 characters can be encrypted. All English letters and numbers can be used as well as the characters !@#$%^&\*()-\_ All letters are automatically converted to uppercase.

![example](./readme-images/example.gif)

This example is from version 1.  In version 2, the same message gives a longer ciphertext, because of the salt and the random letters that hide the length of the message (see below).

![example-v2](./readme-images/example-v2.gif)

The same three pass codes are required for encryption and decryption.  Between 6 to 12 characters per pass code are required. The ability to decrypt your message relies on your ability to keep the code words safe and to use this program.  

![code](./readme-images/code.gif)

This cipher program uses three encryption methods.  Substitution, permutation and random characters.  The substitution and most permutation functions are dictated based on the passcodes.  

![mechanism](./readme-images/mechanism.png)

## Substitutions

Substitutions change the characters.  The substitutions can either be direct substitution or functions of the other characters in the message.

- **Vigenere / Bellaso**

Each letter in the text and in the passcode are converted to respective numbers and added or subtracted together to give a resulting number.  Each resulting number is converted into a letter. Therefore, two same characters can be ciphered into different characters.  As such frequency attacks can be neutralised. 

![Vigenere](./readme-images/Vigenere.gif)

New for version 2: the numbers are added digit by digit instead of mod 49 (see Two kinds of addition below).

- **Chain addition cipher**

Each character from the plaintext message is converted to a number.  A number taken from the passcode is added to first number of the message. Starting from the second position of the message, the resulting number is then added to the preceding number from the message. This means one change in the message will affect all letters in the ciphertext.  Once completed, the numbers will be converted to ciphertext characters.

![chain](./readme-images/chain.gif)

- **Two-character arrays**

The characters from the plaintext message are substituted with characters from a 2D array.  Therefore, each character will become two characters. The two characters from the 2D array representing each letter from the message can be varied in different permutations.

![2d-array](./readme-images/2d-array.gif)

New for version 2: the 2D array is shuffled based on the pass codes, as in the real ADFGVX cipher, so the layout of the array is secret.  In version 1 the array is the same for everyone.  There are about 6 x 10^62 possible arrays, so the same character becomes a different pair of letters depending on the pass codes.

![secret-2d-array](./readme-images/secret-2d-array.gif)

- **Hill function**

The characters are converted into numbers, segmented and grouped into separate 1D matrices. A predefined constant matrix is multiplied by each number from each 1D matrix to give each resulting number.  Each resulting number is converted back into a character. The properties of matrix multiplication mean that the value of the multiplication is a result of the number, its three adjacent numbers and its position in the 1D matrix.  

![Hill](./readme-images/Hill.gif)

New for version 2: instead of a predefined constant matrix, the matrix is made from the pass codes, so it is secret.  A matrix can only be reversed mod 49 if its determinant is not a multiple of 7, so only those matrices are used.  This means the message can always be decrypted.

- **Keyed substitution (new for version 2)**

Each character is swapped for another character using a secret alphabet.  The 49 characters are shuffled into a new order based on the pass codes (the keyed alphabet).  Each character in the text is replaced by the character in the same position of the keyed alphabet.  On its own this is one of the simplest ciphers.  However, unlike the Vigenere and Hill functions, it is not a sum or a product of numbers.  In version 1, the substitutions in the first half of the cipher added up to one simple equation that could be solved with algebra.  The keyed substitution stops this.

![keyed-substitution](./readme-images/keyed-substitution.gif)

- **Playfair cipher (new for version 2)**

The characters are taken two at a time and looked up in a 7 x 7 square.  The 49 characters fit exactly into the square, which is shuffled based on the pass codes.  If the two characters are in the same row, each moves one place to the right.  If they are in the same column, each moves one place down.  Otherwise, each character is replaced by the character in its own row and the other character's column (the other corners of a rectangle).  If the two characters are the same, they are treated as being in the same row, so no filler characters are needed.  Since each pair is changed together, a change to one character also changes its neighbour.

![playfair](./readme-images/playfair.gif)

- **Rotor cipher (new for version 2)**

This is based on the Enigma machine.  Each character passes through three rotors.  Each rotor is wired with a shuffled alphabet based on the pass codes.  After each character, the first rotor steps forward one place.  When the first rotor completes a full turn, the second rotor steps forward, and when the second rotor completes a turn, the third rotor steps forward, like a car's odometer.  This means the same character is ciphered differently at every position in the message.  The rotors only return to the same positions after 117,649 characters, which is longer than any message.  The starting positions of the rotors are also taken from the pass codes and are different in every cycle.  In the program, the rotors work on the pairs of letters from the 2D array (each pair is one of 49 values).  The gif shows the same idea with single characters.

Unlike Enigma, there is no reflector.  Enigma's reflector meant that a letter could never be ciphered as itself, which helped the codebreakers at Bletchley Park break it.  Without a reflector, a character can be ciphered as itself, just as often as in a random substitution.

![rotor](./readme-images/rotor.gif)

- **Two kinds of addition (new for version 2)**

Each of the 49 characters is a number from 0 to 48, which can also be thought of as a row and a column in a 7 x 7 grid.  In version 2 the Vigenere and Bellaso ciphers add the rows and the columns separately (mod 7 each), with no carrying from the columns to the rows.  The chain addition and Hill function still add and multiply the whole number (mod 49).  Each kind of addition on its own can be undone with simple algebra, but mixing the two kinds cannot.  The IDEA cipher uses the same idea.

![two-additions](./readme-images/two-additions.gif)


## Permutations

Permutations change the order of characters in the text.  On its own, permutations offer little protection but in combination with 2D array functions and substitution and random numbers, they can greatly increase the effectiveness of those functions.  

Many permutations in this cipher will rely on number orders from the pass codes.  The characters from the passcode are converted to numbers.  The order of the numbers is recorded and used for the ordering of the permutations.

![permutations](./readme-images/permutations.gif)

- **Column Transposition**

The letters in the text are placed in a matrix.  The order of column transposition is completed as per the order in the pass code

![transposition](./readme-images/transposition.gif)

- **Rearrangement of groups of letters**

Groups of letters are rearranged as per the pass code

![rearrangement-groups](./readme-images/rearrangement-groups.gif)

- **Rearrangement within a group**

Letters within a group are rearranged as per the pass code

![rearrangement-letters](./readme-images/rearrangement-letters.gif)

- **Reversal of letters**

The order of all letters in the text are reversed.  This does not require a pass code.  The function is included in case the code words have a bias towards one end of the text.  Reversing the text ensures both ends of the text are ciphered.  This is to ensure that the cipher has good mixing capabilities in case there is a bias towards one end of the ciphertext.

![reversal](./readme-images/reversal.gif)

- **Grouping odds and evens**

The odd and even letters are grouped together.  The function repeats as dictated by a number from the pass code.  

![odd-even](./readme-images/odd-even.gif)

## Random letters

At certain points during the cipher random letters will be added.  These extra random letters will be diffused into the cipher text through substitution and permutations.  Two random letters are added for every 10 characters, so there are at least 49 x 49 = 2,401 possible ciphertexts for every 10 characters of the message.

![add-random](./readme-images/add-random.gif)

New for version 2: random letters are added to the end of the message until it is a multiple of 100 characters, instead of 10.  This hides the length of the message.  For example, all messages of up to 90 characters give ciphertext of the same length.


## Code numbers and cipher numbers

As shown above the substitution or permutation functions typically use code numbers (generated from the code words) and cipher numbers (generated from the message letters). Both the output from the code numbers and cipher number numbers have shown to generate “random-like” numbers.  Even the smallest change in the code words or the plain text message will result in a seemingly uncorrelated new set of random code numbers and cipher numbers respectively.

## Features of the program

- **Variable cycles**

The cipher program uses between 12 to 60 cycles of the substitution permutation functions listed above.  The number of cycles is based on the code number. Since the number of cycles is variable, it is not known which cycle was the last.  Therefore, it is hard to find a starting point to break the cipher.

- **Orthogonal functions**

The cipher uses 14 lists of code numbers.  12 lists are taken from the same function.  One list uses an additional add-on function based on one of the lists.  This is to ensure that on the exceedingly rare chance of the code numbers being all zeros, that the new list will not be all zeroes.   One additional list is using a separate function.  Both functions produce seemingly random numbers.  Having two separate functions means that it will be harder to break the cipher.

- **Variable list lengths**

The length of each list is between 19 to 43 characters.  The exact length is based on the length of the pass codes.  The variable length of the lists makes it more difficult to determine the period of the substitution ciphers which is a way to start to break the cipher.

- **Randomness**

Many ciphers are based on blocks.  This cipher encrypts the text in one big block.  The program can do this with the addition of two random numbers per ten characters in the message.  Therefore, larger messages will have more random numbers diffused into the message.  So, whether the message to encrypt is small or large, it is not expected to make a difference to the security of the encryption.

## Tips to make strong ciphers

The strength in the cipher lies with the pass codes.  It is recommended to use random passcodes.  Personally, I believe having one passcode using 12 characters, a second passcode of 11 characters and a third passcode of between 10 and 12 would offer the best security.

It is recommended not to use the same passcodes in different messages.

Keep the pass codes as securely as possible 

## Weakness of the cipher

- **Brute force**

The cipher is theoretically vulnerable to brute force attacks.  However, using a random passcode of between 6 to 12 characters for each passcode, there would be between 49^18 to 49^36 possible combinations. Therefore, a brute force is currently not feasible as there are too many possible passcode combinations with current computing strength.

New for version 2: key stretching (see below) makes every guess of the pass codes take about a third of a second and 128 MB of memory, which makes brute force attacks much slower.

- **Dictionary words**

However, if dictionary words are used as the pass codes, then the number of possible combinations is diminished.  There are about 80,000 English words between 6 to 12 characters.  Therefore only 80,000^3 combinations are needed for a brute force attack if English dictionary words were used.

The strength check (see Pass code and message checks below) now rejects pass codes made from common passwords, dictionary words, names, dates and keyboard patterns when you type in your own pass codes.

- **Pass code security**

By far the biggest risk to the security of the cipher is ensuring that the pass codes are kept safe and secure.  If the pass codes are lost, then it is not possible to decrypt the ciphertext.  If the pass codes are found out, then the ciphertext can easily be decrypted using this program.  Ways the pass codes can be found out is during transfer of the passcodes, recording the passcode insecurely either electronically or physically or being coerced to reveal the pass codes 


## Pass code and message checks

- **Hidden pass codes**

When you type in your own pass codes, your typing is hidden so the codes cannot be read over your shoulder or from the screen later.  When encrypting, each code is typed twice so that a typing mistake cannot lock you out of your own message.

- **Strength check**

When encrypting with your own pass codes, the program estimates how many guesses it would take to find all three codes together (using the zxcvbn password strength estimator, which knows common passwords, words, names, dates, keyboard patterns and sequences).  Codes are rejected if they could be found in less than about a million years at a billion guesses a second.  Codes made with `autocode` are always strong enough.

- **Check value**

Before encryption, an 8-character check value made from the message and the pass codes (an HMAC-SHA256) is added to the end of the message.  When decrypting, the program recalculates it.  If a pass code is wrong or the encrypted message has been changed, the check value will not match and the program warns you instead of silently showing scrambled text.  The chance of a wrong pass code getting through is about 1 in 28 trillion.  Because the program now knows where the message ends, the random characters at the end are no longer shown.

Messages encrypted with an older version of the program can still be decrypted.  They will show the warning, as they have no check value, followed by the decrypted text.

- **Key stretching (new for version 2)**

Before they are used, the three pass codes are put through scrypt, a function that is deliberately slow and needs a lot of memory.  It turns them into three new pass codes, and everything in the cipher is made from these new pass codes.  Each attempt to guess the pass codes therefore takes about a third of a second on a typical computer and 128 MB of memory, and the memory needed stops an attacker running huge numbers of guesses at once.  The settings are OWASP's recommended minimum for scrypt.  Every message also starts with 24 random letters (the salt).  This means each message is stretched differently, so guesses cannot be worked out in advance.  The salt does not need to be secret.

## Text files (new for version 2)

Type `encryptfile` to encrypt a text file (up to 10,000 characters) and save the encrypted message to a file, and `decryptfile` to decrypt it again.  Line breaks in the file become spaces, and characters that cannot be encrypted (such as commas and full stops) are left out.  The program tells you how many characters were left out.  An existing file is never replaced unless you agree.

## Final thoughts

I hope you enjoy the cipher.   You can download the program so that you have an offline version.  I developed the cipher as a project while learning python.  I hope that others can see what has been done in this program to also learn python.  I expect there may be ways to improve the code (either to make it more efficient or secure). You may branch off and make new version of the code.

I believe that asymmetric encryption is better than symmetric encryption such as this one due to the ability to send the key.  This program could possibly be tweaked to incorporate an asymmetric key. However, this cipher has its advantages as you can see exactly how the code is encrypted.  I have not found a way to break it other than brute force or insecure pass codes, but it has not been reviewed by cryptography experts.

## Version history

- **Version 1 (October 2021)**: the original cipher.
- **Version 1 update (December 2026)**: fixed crashes when the message or a pass code was empty, made the added letters and padding truly random, accepted encrypted messages pasted in lower case or with extra spaces, and added hidden pass code typing, the strength check and the check value.  Messages from the original version can still be decrypted.
- **Version 2 (December 2026)**: added the keyed substitution, Playfair cipher and rotor cipher, made the 2D array and the Hill matrix secret, mixed two kinds of addition, and added key stretching, hidden message length and text files.  Version 2 can decrypt messages from version 1, but not the other way round.

## How to run 
The program needs Python 3.9 or later.
- **Clone the repository**
```bash
git clone https://github.com/Melpore/SP_network_cipher.git
```
- **Install the libraries the program needs (numpy, sympy and zxcvbn)**
```bash
pip install -r requirements.txt
```
Run the python program: `SP_network_cipher_v2.py` for version 2, or `SP_network_cipher.py` for version 1.  
Follow the instructions.  
Keep the pass codes secret.  

The menu commands are:
- `encrypt`: encrypt a message
- `encryptfile`: encrypt a text file (version 2)
- `decrypt`: decrypt a message
- `decryptfile`: decrypt a text file (version 2)
- `readme`: show the instructions
- `q`: quit

Your typing is hidden when you type in pass codes in Command Prompt, PowerShell or the VS Code terminal.  Some editors' built-in consoles, such as IDLE, cannot hide typing and will show the pass codes on screen.
