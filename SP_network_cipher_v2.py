# A substitution - permutation cipher using a symmetric key.
# Contains a Vigenere cipher, keyed substitution, Playfair cipher, \
# Hill cipher, column transposition, chain addition, ADFGVX-type array \
# cipher and other permutation ciphers.
# Version 2:
# - adds a keyed substitution, a 7 x 7 Playfair cipher and an Enigma-style
#   rotor cipher (without a reflector)
# - shuffles the ADFGVX square and makes the Hill matrix with the pass codes
# - the Vigenere and Bellaso steps add digit by digit (mod 7) while the
#   chain additions and Hill step work mod 49, mixing two kinds of arithmetic
# - stretches the pass codes with scrypt to slow down guessing
# - can encrypt and decrypt text files
# It can still decrypt messages made with version 1 (SP_network_cipher.py).

import hashlib
import hmac
import os
from getpass import getpass
from numpy import array
from secrets import choice
from sympy import Matrix
from zxcvbn import zxcvbn

README = "This is a program designed to encrypt a message of up "\
         "to 10,000 characters using a substitution - permutation\n"\
         "network using a symmetric pass code. All numbers and English " \
         "alphabet characters as well as a space and the symbols " \
         "!@#$%^&*()-_ can be used. All other characters will be ignored.\n" \
         "You will need to set three pass codes to encrypt the message. " \
         "The program can assign a random pass code.\nAll lower case " \
         "characters in the text and codes will be converted to upper case.\n" \
         "When you type in your own pass codes, your typing is hidden and " \
         "each new code must be typed twice. Codes that are too easy to " \
         "guess will not be accepted.\nIf a pass code is wrong or the " \
         "message has been changed, the program will warn you.\n" \
         "This is version 2 of the cipher, which adds a keyed substitution, " \
         "a Playfair cipher and an Enigma-style rotor cipher, uses a secret " \
         "keyed ADFGVX square and " \
         "mixes two kinds of arithmetic. Your pass codes are also stretched " \
         "(with scrypt), so each attempt to guess them takes about a third " \
         "of a second, and the Hill matrix is made from them too. Messages " \
         "are padded so their length only shows to the nearest 100 " \
         "characters. It can also decrypt messages made with version 1.\n" \
         "You can encrypt a text file (up to 10,000 characters) and save " \
         "the result to a file, and decrypt it the same way. Line breaks in " \
         "the file become spaces.\n" \
         "Just follow the instructions in the menu."

HELP = """
Type `encrypt` to encrypt a message.
Type `encryptfile` to encrypt a text file.
Type `decrypt` to decrypt a message.
Type `decryptfile` to decrypt a text file.
Type `readme` for the instructions.
Type `q` to quit.
"""

HELP_ENCRYPT = """
Type `owncode` to type in your own pass code.
Type `autocode` to generate a random code for the encryption.
Type `b` to go back.
Type `q` to quit.
"""

# Sets lists and matrices
REFERENCE_LIST = [
    "^", "T", "X", "(", "2", "S", "C", "8", "Z", "%",
    "O", "*", "I", "E", "0", "J", "@", "6", "P", "9",
    "F", "Y", "1", "!", "?", "7", "Q", "G", "$", "U",
    "L", "R", "H", "5", "M", "3", "K", "_", ")", "A",
    "V", "4", "N", "#", "-", "D", "W", "&", "B"
]
CODE_LIST = [
    "WN", "MZ", "AN", "MV", "AW", "VA", "NM", "VN",
    "ZW", "VW", "MA", "ZM", "MN", "XM", "AV", "ZA",
    "NX", "NA", "VM", "VV", "WA", "AX", "VX", "WM",
    "ZN", "AZ", "WV", "WW", "MX", "AA", "VZ", "XW",
    "MW", "NW", "WX", "XZ", "NV", "ZZ", "XA", "ZV",
    "MM", "ZX", "XN", "NN", "AM", "NZ", "XV", "WZ", "XX"
]
CODE_LETTER = ["A", "M", "N", "W", "V", "X", "Z"]
REFERENCE_LEN = len(REFERENCE_LIST)
# All characters except '?' (which stands for a space). Used for the check
# value and the random padding, so the last '?' always marks the padding
NO_SPACE_LIST = [c for c in REFERENCE_LIST if c != "?"]
CHECK_LEN = 8
# The three pass codes together must take at least this many guesses,
# which is about a million years on average at a billion guesses a second
MIN_GUESSES_LOG10 = 23
STRENGTH_WORDS = ["very weak", "weak", "fair", "strong", "very strong"]
# The 49 characters fit exactly into a 7 x 7 Playfair square
PLAYFAIR_SIZE = 7
# Number of rotors in the Enigma-style rotor cipher
ROTOR_COUNT = 3
# Key stretching with scrypt, using OWASP's minimum recommended settings
# (N = 2^17, r = 8, p = 1). Each try takes about a third of a second and
# 128 MB of memory, which slows down anyone guessing the pass codes
SCRYPT_N = 2 ** 17
SCRYPT_R = 8
SCRYPT_P = 1
# Each version 2 message starts with this many random AMNVWXZ letters
# (the salt for the key stretching)
SALT_LEN = 24
# Messages are padded with random characters to a multiple of this length,
# so the encrypted message only shows the length to the nearest 100
LENGTH_BLOCK = 100
# Longest message (or text file) that can be encrypted
MAX_LENGTH = 10000
HILL_CODE = array([
    49, 34, 31, 5, 3, 21, 17, 18,
    13, 8, 19, 44, 17, 28, 34, 28
])
HILL_MATRIX = HILL_CODE.reshape(4, 4)
HILL_MATRIX_INV = array(Matrix(HILL_MATRIX).inv_mod(REFERENCE_LEN))


def validate_code(user_defined, used_codes, new_code=False):
    """
    Validates user input codes. The typing is hidden, so new codes
    (for encryption) are typed twice and checked for very weak codes.
    """
    while True:
        error = ""
        code = getpass(user_defined).strip().upper()
        if len(code) > 12 or len(code) < 6:
            error += "The pass code should be between 6 and 12 characters.\n"
        if any([c not in REFERENCE_LIST for c in code]):
            error += "Invalid character used.\n"
        if code in used_codes:
            error += "Code is already used.\n"
        # set() of an empty code is empty, so an empty entry no longer crashes
        if len(set(code)) == 1:
            error += "Code cannot consist of only one letter.\n"
        if new_code and not error:
            # Rejects common passwords, sequences and codes very similar
            # to the codes already typed in
            result = zxcvbn(code, user_inputs=[c.lower() for c in used_codes])
            if result["score"] == 0:
                error += "This pass code is far too easy to guess. "
                error += result["feedback"]["warning"] + "\n"
        if new_code and not error:
            if getpass("Type the same pass code again: ").strip().upper() \
                    != code:
                error += "The two pass codes did not match.\n"
        if not error:
            used_codes.append(code)
            return code
        print(error)


def owncode(new_codes=False):
    """
    Prompts for pass codes and validates them.
    New codes (for encryption) must be hard to guess when taken together.
    Returns None if the user chooses to go back.
    """
    print("\nThe pass code must be between 6 and 12 characters.")
    print("Your typing will be hidden.")
    while True:
        codes = []
        usedCodes = []
        for i in range(3):
            temp = f"Please type in your pass code {i + 1}: "
            codes.append(validate_code(temp, usedCodes, new_codes))
        if not new_codes:
            return codes
        weak_message = _check_strength(codes)
        if not weak_message:
            return codes
        print(weak_message)
        if input("Press Enter to try again or type `b` to go back: ") \
                .strip().lower() == "b":
            return None


def _check_strength(codes):
    """
    Estimates how many guesses it would take to find all three pass codes.
    Returns a message if they are too easy to guess, otherwise "".
    """
    results = [zxcvbn(code) for code in codes]
    total_log10 = sum(result["guesses_log10"] for result in results)
    if total_log10 >= MIN_GUESSES_LOG10:
        return ""
    seconds = 10 ** total_log10 / 2 / 1e9
    message = ("\nThese pass codes are too easy to guess. Someone trying a "
               "billion guesses a second could find all three in about "
               f"{_duration(seconds)}.\n")
    for i, result in enumerate(results):
        message += f"Pass code {i + 1}: {STRENGTH_WORDS[result['score']]}. "
        message += result["feedback"]["warning"] + "\n"
    message += ("Use longer codes, mix in numbers and symbols, and avoid "
                "words, names and dates. For the strongest codes, go back "
                "and choose `autocode`.")
    return message


def _duration(seconds):
    """Describes a number of seconds in words."""
    for unit, size in (("years", 3.156e7), ("days", 86400),
                       ("hours", 3600), ("minutes", 60)):
        if seconds >= size:
            amount = f"{seconds / size:,.0f}"
            if amount == "1":
                unit = unit[:-1]
            return f"{amount} {unit}"
    return "less than a minute"


def autocode():
    """Generates three private keys, displays and returns them."""
    codes = []
    usedCodes = []
    for _ in range(3):
        codes.append("".join([choice(REFERENCE_LIST) for __ in range(12)]))
        usedCodes.append(codes[-1])
    print("\nYour three code words are:")
    for i, code in enumerate(codes):
        print(f"Pass code {i + 1}: {code}")
    return codes


def setplaintext():
    """Prompts for plaintext and validates it."""
    while True:
        plaintext = input("\nType in message to encrypt (Characters up to "
                          "10,000 with spaces are allowed): ")
        error = ""
        if len(plaintext) > MAX_LENGTH:
            error += "Your message is too long.\n"
        if "?" in plaintext:
            error += "'?' cannot be used.\n"
        if not _substitute(plaintext.upper()):
            error += "The message has no characters that can be encrypted.\n"
        if not error:
            return plaintext
        print(error)


def validdate_message(message):
    """
    Checks that the encrypted message is a multiple of 24
    (excluding spaces and line breaks) and only contains valid letters
    """
    # Ignores all spaces and line breaks, so a message pasted with extra
    # or missing spaces is still accepted
    letters = "".join(message.split())
    if not letters or len(letters) % 24 != 0:
        return False
    for c in letters:
        if c not in CODE_LETTER:
            return False
    return True

def _substitute(text, spaces=True):
    """Substitutes spaces and removes invalid characters."""
    ciphertext = ""
    for c in text:
        if c in REFERENCE_LIST:
            cipher_letter = c
        elif c == " " and spaces:
            cipher_letter = "?"
        else:
            cipher_letter = ""
        ciphertext += cipher_letter
    return ciphertext


def _add_random(ciphertext):
    """
    Adds a space and then random letters to the end of the plaintext until
    the message length is a multiple of 100 (version 2; it was 10)
    """
    # At least one random letter is always added, so the same message with
    # the same pass codes never gives the same ciphertext twice
    # The random letters never include '?', so the last '?' marks the start
    # of the padding when decrypting
    # Padding to a multiple of 100 hides the length of the message: all
    # messages of up to 90 characters look the same size, and so on
    ciphertext += "?" + choice(NO_SPACE_LIST)
    while len(ciphertext) % LENGTH_BLOCK != 0:
        ciphertext += choice(NO_SPACE_LIST)
    return ciphertext


def _check_value(codes, text):
    """
    Creates a check value from the message and the pass codes.
    Any change to the message or the codes gives a different check value.
    """
    key = "\n".join(codes).encode()
    digest = hmac.new(key, text.encode(), hashlib.sha256).digest()
    number = int.from_bytes(digest, "big")
    check = ""
    for _ in range(CHECK_LEN):
        number, index = divmod(number, len(NO_SPACE_LIST))
        check += NO_SPACE_LIST[index]
    return check


def _add_two_random(ciphertext):
    """Adds two random letters for every 10 characters"""
    temp_word = ""
    for j in range(len(ciphertext) // 10):
        temp_word += (choice(REFERENCE_LIST) +
                      ciphertext[j * 10: j * 10 + 10] +
                      choice(REFERENCE_LIST))
    ciphertext = temp_word
    return ciphertext


def _remove_two_random(ciphertext):
    """Removes the two random characts for every twelve characters."""
    temp_word = ""
    for j in range(len(ciphertext) // 12):
        temp_word += ciphertext[j * 12 + 1: j * 12 + 11]
    ciphertext = temp_word
    return ciphertext


def setencryptedtext():
    """Prompts for encrypted text."""
    while True:
        # Accepts a message pasted in lower case or with extra spaces
        encrypted = input("\nType in the encrypted message: ").strip().upper()
        if validdate_message(encrypted):
            return encrypted
        print("Invalid code, try again")


def _rearrangement(code1, code2, code3):
    """Rearrangement of code words to form code and code orders."""
    # Ensures that the list lengths will be variable
    # The length of the lists are variable so that it's more difficult \
    # to crack the encrypted message
    c1_len = len(code1) - 6
    c2_len = len(code2) - 6
    c3_len = len(code3) - 6
    extra_len = [2 * c1_len + c2_len + c3_len, 2 * c2_len + c3_len, \
                 2 * c3_len + c1_len + c2_len, 2 * c3_len + c2_len, \
                 2 * c2_len + c3_len + c1_len, 2 * c1_len + c2_len, \
                 3 * c1_len + c2_len, 3 * c3_len + c2_len, \
                 3 * c2_len + c1_len, 3 * c3_len + c1_len, \
                 3 * c1_len + c2_len, 3 * c2_len + c3_len]
    combined = code3 + code1  + code2
    combined = _shift(combined)
    combined = combined[0]
    total_a = sum(combined)
    code = ""

    # Combines the code word into one variable
    # Since code words could be between 6 to 12 characters, 6 letters \
    # are taken from the start of the word and 6 characters are taken from \
    #the end of the word
    # This also makes the length of the combined word the same regardless \
    # of whether the code word was 6 or 12 characters or in between
    for i in range(6):
        temp = code1[i] + code2[-i] + code3[i] + code1[-i] + \
            code2[i] + code3[-i]
        code += temp
    # Duplicates the combined code word so that there is sufficent length
    code = code * 16
    # Converts the code to a number list as per the order of the reference list
    code = _shift(code)
    code = code[0]
    total_b = sum(code)

    # Generates a seemingly  random set of numbers based on the pass codes
    code = _generate_code_list(code, total_a, True)

    # Generates an orthogonal list so that the numbers are created by at \
    # least two separate functions
    extra_list = code3 + code2 + code3 + code1 + code2
    extra_list = _shift(extra_list)
    extra_list = extra_list[0]
    extra_list = [((element + 1) * 103 % \
             REFERENCE_LEN) for element in extra_list]
    extra_list = _generate_code_list(extra_list, total_b)

    # Generates a second orthogonal list.
    # This list ensures that on the exceedingly rare chance that the \
    # numbers in the list are all zeroes, that at least one list will \
    #have non-zeros
    code_reference = []
    code_list = []
    code_list = code[2 * 45 : 2 * 45 + 19 + extra_len[2]]
    temp = []
    for i in range(len(code_list)):
        temp.append(((code[i] + i + 1) * 97) % REFERENCE_LEN)
    code_list = temp
    for i in range(12):
       temp =  code[i * 45 : i * 45 + 19 + extra_len[i]]
       code_reference.append(temp)

    # Inserts the orthogonal lists
    code_reference.insert(4, code_list)
    code_reference.insert(5, extra_list)

    # Finds the order of the numbers in the lists.
    # This is required for many of the permutations
    code_order5 = []
    for i in range(15):
       temp =  _order(code[37 * i : 37 * i + 5])
       code_order5.append(temp)
    code_order6 = []
    for i in range(11):
       temp =  _order((code[19 * i : 19 * i + 6]))
       code_order6.append(temp)
    code_order24 = []
    for i in range(13):
       temp =  _order(code[29 * i : 29 * i + 24])
       code_order24.append(temp)
    # The inverse order is required to reverse the permutations
    code_order5_inv = _get_inv_order(*code_order5)
    code_order6_inv = _get_inv_order(*code_order6)
    code_order24_inv = _get_inv_order(*code_order24)

    # Selects an arbitrary list or number to generate a seemingly random number
    code_a = code_reference[3][10:19]
    code_b = code_reference[7][10:20]
    extra_cycle = code_reference[10][15]

    return code_reference, code_order5, code_order6, code_order24, \
    code_a, code_b, code_order5_inv, code_order6_inv, code_order24_inv, \
    extra_cycle


def _generate_code_list (code, total, first_list=False):
    """Generates a random-like sequence of numbers to be used for the codes"""
    temp = []
    for i in range(len(code)):
        temp.append(((code[i] + i + 1) * 37 + total) % REFERENCE_LEN)
    code = temp
    # All other functions are just permutations, or substitutions by \
    # adding constants or variables
    code = code[::-1]
    temp = []
    for k in range(code[5]):
        temp = []
        for j in range(len(code) // 2):
            temp.append(code[2 * j + 1])
        for j in range(len(code) // 2):
            temp.append(code[2 * j])
        code = temp
    temp = []
    for i in range(len(code)):
        temp.append((code[i] + code[i % 13]) % REFERENCE_LEN)
    code = temp
    temp = [code[-1] % REFERENCE_LEN]
    for i in range(len(code) - 1):
        temp.append((temp[-1] + code[i]) % REFERENCE_LEN)
    code = temp
    code = [((element + code[12] + 55) * 161 % \
             REFERENCE_LEN) for element in code]
    # This ensures again that the main list is processed in a \
    # different way to the orthogonal list
    if first_list:
        temp_word = ""
        for i in range(len(code)):
            temp_word += CODE_LIST[code[i]]
        code_word = ""
        for j in range(len(temp_word) // 2):
            code_word += temp_word[2 * j + 1]
        for j in range(len(temp_word) // 2):
            code_word += temp_word[2 * j]
        temp_word = "".join(reversed(code_word))
        code = ""
        for j in range(len(temp_word) // 2):
            temp = CODE_LIST.index(temp_word[2 * j] + temp_word[2 * j + 1])
            code += REFERENCE_LIST[temp]
        code = _shift(code)
        code = code[0]
    temp = []
    for i in range(len(code)):
        temp.append(((code[i] + i + 1) * 29 + 31) % REFERENCE_LEN)
    code = temp
    code = code[::-1]
    temp = []
    for k in range(code[5]):
        temp = []
        for j in range(len(code) // 2):
            temp.append(code[2 * j + 1])
        for j in range(len(code) // 2):
            temp.append(code[2 * j])
        code = temp
    temp = [code[-1] % REFERENCE_LEN]
    for i in range(len(code) - 1):
        temp.append((temp[-1] + code[i]) % REFERENCE_LEN)
    code = temp
    code = [((element + code[12] + 55) * 87 % \
             REFERENCE_LEN) for element in code]
    temp = []
    for k in range(code[5]):
        temp = []
        for j in range(len(code) // 2):
            temp.append(code[2 * j + 1])
        for j in range(len(code) // 2):
            temp.append(code[2 * j])
        code = temp
    temp = [code[-1] % REFERENCE_LEN]
    for i in range(len(code) - 1):
        temp.append((temp[-1] + code[i]) % REFERENCE_LEN)
    code = temp
    return code


def _order(code):
    """Puts the elements into order and finds to order of the pass code."""
    order = []
    sorted_code = sorted(code)
    for i, c in enumerate(code):
        order.append(sorted_code.index(c))
        sorted_code[order[i]] = "%"
    return order


def _shift(*codes):
    """Finds the shifts needed from the substitution code word."""
    code_numbers = []
    for code in codes:
        code_number = []
        for n in range(len(code)):
            code_number.append(REFERENCE_LIST.index(code[n % len(code)]))
        code_numbers.append(code_number)
    return code_numbers


def _get_inv_order(*orders):
    """Calculates and returns inverse matrix."""
    code = orders[0]
    inv_order = []
    for order in (orders):
        order_inv = [order.index(i) for i, _ in enumerate(code)]

        inv_order.append(order_inv)
    return inv_order


def _adds_spaces(ciphertext):
    """Adds one space for every five characters in the final ciphertext."""
    temp_word = ""
    for j in range(len(ciphertext) // 5):
        temp_word += ciphertext [j * 5 : j * 5 + 5] + " "
    if len(ciphertext) % 5 != 0:
        for k in range (len(ciphertext) % 5):
            temp_word +=  ciphertext[k - len(ciphertext) % 5]
    ciphertext = temp_word
    return ciphertext


def _reinstate_space(ciphertext):
    """Converts the ? back into a space."""
    temp_word = ""
    for c in ciphertext:
        if c == "?":
            cipher_letter = " "
        else:
            cipher_letter = c
        temp_word += cipher_letter
    ciphertext = temp_word
    return ciphertext


def _get_cipher_number(ciphertext, square=CODE_LIST):
    """Finds the AMNVWXZ reference number of the array letters."""
    cipher_number = []
    for j in range(len(ciphertext) // 2):
        code = ciphertext[2 * j] + ciphertext[2 * j + 1]
        cipher_number.append(square.index(code))
    return cipher_number


def _digit_add(a, b, sign=1):
    """
    Adds (sign=1) or subtracts (sign=-1) two numbers from 0 to 48 digit
    by digit. Each number is a row and a column in a 7 x 7 grid
    (number = 7 x row + column). The rows and the columns are added
    separately, mod 7 each, with no carrying from the column to the row.
    """
    row = (a // 7 + sign * (b // 7)) % 7
    column = (a % 7 + sign * (b % 7)) % 7
    return 7 * row + column


def _letter_add(pair, number, sign=1):
    """
    Adds (sign=1) or subtracts (sign=-1) a number from 0 to 48 to a pair
    of AMNVWXZ letters, one letter at a time. The first letter moves along
    A M N W V X Z by the number's row and the second letter by its column,
    mod 7 each, with no carrying between the two letters.
    """
    first = (CODE_LETTER.index(pair[0]) + sign * (number // 7)) % 7
    second = (CODE_LETTER.index(pair[1]) + sign * (number % 7)) % 7
    return CODE_LETTER[first] + CODE_LETTER[second]


def _vigenere(ciphertext, code_reference, i, cycle, decrypt=False,
              digitwise=False):
    """
    Encrypts or decrypts using the message Vigenere / Bellaso cipher.
    digitwise=True (version 2) adds digit by digit (mod 7, no carrying)
    instead of mod 49, so it does not mix with the chain addition's mod 49.
    """
    temp_word = ""
    code_number = []
    mult = 1
    if decrypt:
        # Multiplying by -1 is needed for the decryption
        mult = -1
        # The order of the list needs to be reverse for decryption
        i = cycle - 1 - i
    for n in range(len(ciphertext)):
        code_number.append(
            mult * code_reference[i % len(code_reference)][n % \
                                len(code_reference[i % len(code_reference)])])
    for j in range(len(ciphertext)):
        if digitwise:
            # Subtracts the code number's row and column separately (adds
            # them back for decryption)
            index = _digit_add(REFERENCE_LIST.index(ciphertext[j]),
                               abs(code_number[j]), -mult)
        else:
            index = REFERENCE_LIST.index(
                ciphertext[j]) - code_number[j] % REFERENCE_LEN
        temp_word += REFERENCE_LIST[index]
    ciphertext = temp_word
    return ciphertext


def _bellaso(ciphertext, code_reference, i, cycle, decrypt=False,
             digitwise=False, square=CODE_LIST):
    """
    Encrypts or decrypts using the message Vigenere / Bellaso cipher.
    digitwise=True (version 2) moves each letter of a pair separately
    (mod 7, no carrying) instead of adding to the pair's number mod 49,
    so it does not mix with the Hill and chain addition's mod 49.
    """
    temp_word = ""
    cipher_number = _get_cipher_number(ciphertext, square)
    mult = 1
    if decrypt:
        # Multiplying by -1 is needed for the decryption
        mult = -1
        # The order of the list needs to be reverse for decryption
        i = cycle -1 - i
    # First number the code number is added
    # Second number, the code number is subtracted
    # The opposite occurs for decryption
    # This is to make it harder to determine the length of the code list
    for j in range(len(cipher_number) // 2):
        key1 = 37 * code_reference[i % len(code_reference)][\
                        2 * j % len(code_reference[i % len(code_reference)])]
        key2 = 37 * code_reference[i % len(code_reference)][\
                    (2 * j + 1) % len(code_reference[i % len(code_reference)])]
        if digitwise:
            temp_word += _letter_add(ciphertext[4 * j: 4 * j + 2],
                                     key1 % REFERENCE_LEN, mult)
            temp_word += _letter_add(ciphertext[4 * j + 2: 4 * j + 4],
                                     key2 % REFERENCE_LEN, -mult)
        else:
            index1 = (cipher_number[2 * j] + mult * key1) % REFERENCE_LEN
            index2 = (cipher_number[2 * j + 1] - mult * key2) % REFERENCE_LEN
            temp_word += square[index1] + square[index2]
    ciphertext = temp_word
    return ciphertext


def _hash_numbers(seed):
    """
    Produces an endless stream of numbers from 0 to 255 from a seed,
    by hashing the seed together with a counter (1, 2, 3 ...).
    The same seed always gives the same stream.
    """
    counter = 0
    while True:
        counter += 1
        block = hashlib.sha256(seed + counter.to_bytes(4, "big")).digest()
        for number in block:
            yield number


def _keyed_alphabet(codes, purpose, items=REFERENCE_LIST):
    """
    Shuffles the 49 characters (or the 49 letter pairs of the ADFGVX
    square) into a secret order based on the pass codes.
    The purpose (e.g. "substitution", "playfair" or "adfgvx") is mixed in,
    so each use gets its own unrelated order.
    """
    seed = hashlib.sha256(("\n".join(codes) + "\n" + purpose).encode()).digest()
    numbers = _hash_numbers(seed)
    alphabet = items[:]
    # Fisher-Yates shuffle: each character swaps with a randomly chosen
    # character at or before its position
    for i in range(len(alphabet) - 1, 0, -1):
        # Numbers above the largest multiple of (i + 1) are skipped, so
        # every position is equally likely
        limit = 256 - 256 % (i + 1)
        number = next(numbers)
        while number >= limit:
            number = next(numbers)
        j = number % (i + 1)
        alphabet[i], alphabet[j] = alphabet[j], alphabet[i]
    return alphabet


def _keyed_numbers(codes, purpose, count):
    """
    Makes a list of secret numbers from 0 to 48 based on the pass codes,
    e.g. the starting positions of the rotors.
    """
    seed = hashlib.sha256(("\n".join(codes) + "\n" + purpose).encode()).digest()
    numbers = _hash_numbers(seed)
    # Numbers of 245 and above are skipped, so every value from 0 to 48
    # is equally likely
    limit = 256 - 256 % REFERENCE_LEN
    result = []
    while len(result) < count:
        number = next(numbers)
        if number < limit:
            result.append(number % REFERENCE_LEN)
    return result


def _rotor(ciphertext, rotors, starts, square, decrypt=False):
    """
    Enigma-style rotor cipher on each pair of AMNVWXZ letters (one of 49
    values in the square). Each value passes through the secretly wired
    rotors in turn. The first rotor steps forward after every pair, the
    second each time the first completes a full turn, and the third each
    time the second completes a turn, like a car's odometer.
    There is no reflector, so unlike Enigma a value can encrypt to itself.
    """
    size = REFERENCE_LEN
    number_of = {pair: n for n, pair in enumerate(square)}
    wirings = rotors
    if decrypt:
        # Reverses the wiring of each rotor
        wirings = []
        for rotor in rotors:
            inverse = [0] * size
            for n, wire in enumerate(rotor):
                inverse[wire] = n
            wirings.append(inverse)
    temp_word = ""
    for j in range(len(ciphertext) // 2):
        value = number_of[ciphertext[2 * j] + ciphertext[2 * j + 1]]
        # Finds the position of each rotor for this pair (odometer stepping)
        offsets = []
        carry = j
        for start in starts:
            total = start + carry
            offsets.append(total % size)
            carry = total // size
        # Passes through rotors 1, 2, 3 (back through 3, 2, 1 to decrypt)
        order = range(len(wirings))
        if decrypt:
            order = reversed(order)
        for k in order:
            value = (wirings[k][(value + offsets[k]) % size] - offsets[k]) \
                % size
        temp_word += square[value]
    ciphertext = temp_word
    return ciphertext


def _keyed_substitution(ciphertext, alphabet, decrypt=False):
    """
    Replaces each character with the character in the same position of
    the secret keyed alphabet (a mixed alphabet / simple substitution).
    """
    # Unlike the Vigenere and Hill steps, this is not a sum or a product,
    # so it stops the steps A to F from adding up to one linear step
    if decrypt:
        table = dict(zip(alphabet, REFERENCE_LIST))
    else:
        table = dict(zip(REFERENCE_LIST, alphabet))
    temp_word = ""
    for c in ciphertext:
        temp_word += table[c]
    ciphertext = temp_word
    return ciphertext


def _playfair(ciphertext, square, decrypt=False):
    """
    Encrypts or decrypts pairs of characters with a 7 x 7 Playfair square.
    Same row: each character moves one place right (left to decrypt).
    Same column: each character moves one place down (up to decrypt).
    Otherwise: each character takes the column of the other character.
    """
    size = PLAYFAIR_SIZE
    step = -1 if decrypt else 1
    position = {c: divmod(n, size) for n, c in enumerate(square)}
    temp_word = ""
    for j in range(len(ciphertext) // 2):
        row_a, col_a = position[ciphertext[2 * j]]
        row_b, col_b = position[ciphertext[2 * j + 1]]
        # A pair of the same character counts as the same row, so every
        # pair can be reversed and no filler characters are needed
        if row_a == row_b:
            col_a = (col_a + step) % size
            col_b = (col_b + step) % size
        elif col_a == col_b:
            row_a = (row_a + step) % size
            row_b = (row_b + step) % size
        else:
            col_a, col_b = col_b, col_a
        temp_word += square[row_a * size + col_a] + square[row_b * size + col_b]
    ciphertext = temp_word
    return ciphertext


def _2D_array(ciphertext, square=CODE_LIST):
    """ Converts the letters to a 2D array as per the code list."""
    # The letters are converted as per an array but rather by the index \
    # of the code list constant
    # In version 2 the square is shuffled with the pass codes, as in the
    # real ADFGVX cipher, so its layout is secret
    temp_word = ""
    for j in range(len(ciphertext)):
        temp = REFERENCE_LIST.index(ciphertext[j])
        temp_word += square[temp]
    ciphertext = temp_word
    return ciphertext


def _retrun_from_array(ciphertext, square=CODE_LIST):
    """ Converts the back to single letters as per the reference list."""
    temp_word = ""
    for j in range(len(ciphertext) // 2):
        temp = square.index(ciphertext[2 * j] + ciphertext[2 * j + 1])
        temp_word += REFERENCE_LIST[temp]
    ciphertext = temp_word
    return ciphertext


def _chain_addition(ciphertext, code_a, code_b, i, array_letter=False,
                    square=CODE_LIST):
    """
    Adds the value of the current letter
    with the value of the last letter in the new word.
    """
    temp_word = ""
    cipher_number = []
    if array_letter:
        cipher_number = _get_cipher_number(ciphertext, square)
    else:
        for j in range(len(ciphertext)):
            code = ciphertext[j]
            cipher_number.append(REFERENCE_LIST.index(code))
    # The first number is taken from a code list
    # All other numbers taken from the message
    cipher_number2 = [(code_a[i % len(code_a)] + 1 + \
                       cipher_number[0]) % REFERENCE_LEN]
    for j in range(len(cipher_number) - 1):
        temp = cipher_number2[-1] + cipher_number[j + 1]
        cipher_number2.append(temp % REFERENCE_LEN)
    # Once the numbers have been added from start to the end of the message,
    # The numbers are added again from the end of the message to the start
    # Adding numbers form both ends means that any one character difference \
    # in the message would effect all characters
    temp = code_b[i % len(code_b)] + cipher_number2[len(cipher_number2) - 1]
    cipher_number3 = [temp % REFERENCE_LEN]
    for j in range(len(cipher_number2) - 1):
        temp = cipher_number3[0] + cipher_number2[len(cipher_number2) - 2 - j]
        cipher_number3.insert(0, temp % REFERENCE_LEN)
    if array_letter:
        for j in range(len(cipher_number3)):
            index = square[cipher_number3[j]]
            temp_word += index
    else:
        for j in range(len(cipher_number3)):
            index = REFERENCE_LIST[cipher_number3[j]]
            temp_word += index
    ciphertext = temp_word
    return ciphertext


def _chain_sub(ciphertext, code_a, code_b, i, cycle, array_letter= False,
               square=CODE_LIST):
    """
    Subtracts the value of the current letter
    with the value of the last letter in the new word.
    """
    codelist1 = []
    codelist2 = []
    codelist3 = []
    i = cycle - 1 - i
    if array_letter:
        codelist1 = _get_cipher_number(ciphertext, square)
    else:
        for j in range(len(ciphertext)):
            codelist1.append(REFERENCE_LIST.index(ciphertext[j]))
    # Subtracts The first number by the second number
    # The the resulting number by the thrid number and so forth
    for j in range(len(codelist1) - 1):
        difference = codelist1[j] - codelist1[j + 1]
        if difference >= 0:
            value = difference
        else:
            value = codelist1[j] + (REFERENCE_LEN - codelist1[j + 1])
        codelist2.append(value)
    # The last number is subtracted by the code list number
    # The remaining number is eliminated as this number was from the code list
    difference = codelist1[j + 1] - code_b[i % len(code_b)]
    if difference >= 0:
        value = difference
    else:
        value = codelist1[j + 1] + (REFERENCE_LEN - code_b[i % len(code_b)])
    codelist2.append(value)
    # The process repeats going from the other end of the message
    # Subtracts The last number by the second last number
    # The the resulting number by the thrid last number and so forth
    for j in range(len(codelist2) - 1):
        difference = codelist2[-1 - j] - codelist2[-2 - j]
        if difference >= 0:
            value = difference
        else:
            value = codelist2[-1 - j] + (REFERENCE_LEN - codelist2[-2 - j])
        codelist3.insert(0, value)
    # The first number is subtracted by the code list number
    # The remaining number is eliminated as this number was from the code list
    difference = codelist2[0] - code_a[i % len(code_a)] - 1
    if difference >= 0:
        value = difference
    else:
        value = codelist2[0] + (REFERENCE_LEN - code_a[i % len(code_a)] - 1)
    codelist3.insert(0, value)
    temp_word = ""
    if array_letter:
        for j in range(len(codelist3)):
            temp_word += square[codelist3[j]]
    else:
        for j in range(len(codelist3)):
            temp_word += REFERENCE_LIST[codelist3[j]]
    ciphertext = temp_word
    return ciphertext


def _get_matrix(cipher_number, hill_matrix, cycle_number):
    """Takes a fragment of the number list and multiples by the
    inverse mod Hill matrix, then adds the product into a new list."""
    code_matrix = []
    # Multiplies the matrices together mean that the value of the is a \
    # function of the number, its three adjacent numbers and its position \
    # in the 1D matrix
    for n in range(cycle_number):
        fragment = cipher_number[n * 4 : n * 4 + 4]
        fragment = (hill_matrix.dot(fragment) % REFERENCE_LEN).tolist()
        for frag in fragment:
            code_matrix.append(frag)
    return code_matrix


def _keyed_hill_matrices(codes):
    """
    Makes a secret 4 x 4 Hill matrix from the pass codes (version 2), and
    its inverse for decryption. A matrix can only be reversed mod 49 if its
    determinant is not a multiple of 7, so other matrices are skipped.
    """
    attempt = 0
    while True:
        attempt += 1
        numbers = _keyed_numbers(codes, f"hill {attempt}", 16)
        matrix = Matrix(4, 4, numbers)
        if matrix.det() % 7 != 0:
            inverse = matrix.inv_mod(REFERENCE_LEN)
            return (array([[int(x) for x in matrix.row(r)] for r in range(4)]),
                    array([[int(x) for x in inverse.row(r)] for r in range(4)]))


def _hill_function(ciphertext, decrypt=False, square=CODE_LIST,
                   matrix=HILL_MATRIX, matrix_inv=HILL_MATRIX_INV):
    """Multiples a letter by a matrix function."""
    # Version 2 passes in the secret keyed matrix and its inverse
    cipher_number = _get_cipher_number(ciphertext, square)
    cycle = len(cipher_number) // 4
    if decrypt:
        code_matrix = _get_matrix(cipher_number, matrix_inv, cycle)
    else:
        code_matrix = _get_matrix(cipher_number, matrix, cycle)
    temp_word = ""
    for code in code_matrix:
        temp_word = temp_word + square[code]
    ciphertext = temp_word
    return ciphertext


def _odds_evens(ciphertext, code_reference, i):
    """Groups the odd and even letters numerous times as per the code list."""
    # Since the letters are from a 2D array, rearranging the order will \
    # result in different code list index numbers
    for k in range(code_reference[i % (len(code_reference))] + 1):
        temp_word = ""
        for j in range(len(ciphertext) // 2):
            temp_word += ciphertext[2 * j + 1]
        for j in range(len(ciphertext) // 2):
            temp_word += ciphertext[2 * j]
        ciphertext = temp_word
    return ciphertext


def _back_odd_evens(ciphertext, code_reference, i, cycle):
    """
    Groups back the odd and even letters numerous times
    as dictated by the code list.
    """
    i = cycle - 1 - i
    for k in range(code_reference[i % (len(code_reference))] + 1):
        temp_word = ""
        for j in range(len(ciphertext) // 2):
            temp_word += ciphertext[len(ciphertext) // 2 + j] + ciphertext[j]
        ciphertext = temp_word
    return ciphertext


def _reversal(ciphertext):
    """Reverse the order of the text."""
    # Since the letters are from a 2D array, rearranging the order will \
    # result in different code list index numbers
    temp_word = "".join(reversed(ciphertext))
    ciphertext = temp_word
    return ciphertext


def _rearrange(ciphertext, order_code, i, cycle, decrypt=False):
    """Rearranges a section of letters."""
    # Since the letters are from a 2D array, rearranging the order will \
    # result in different code list index numbers
    temp_word = ""
    code_len = len(order_code[i % len(order_code)])
    if decrypt:
        i = cycle - 1 - i
    for j in range(len(ciphertext) // code_len):
        for k in range(code_len):
            temp = order_code[i % len(order_code)][k % code_len]
            temp_word += ciphertext[temp + j * code_len]
    ciphertext = temp_word
    return ciphertext


def _group_rearrange(ciphertext, order_code, i):
    """Rarranges sections of letters."""
    # Since the letters are from a 2D array, rearranging the order will \
    # result in different code list index numbers
    temp_word = ""
    section_len = len(ciphertext) // len(order_code[i % len(order_code)])
    code_len = len(order_code[i % len(order_code)])
    for k in range(code_len):
        a = section_len * order_code[i % len(order_code)][k]
        b = section_len * order_code[i % len(order_code)][k] + section_len
        temp_word += ciphertext[a:b]
    ciphertext = temp_word
    return ciphertext


def _group_back(ciphertext, inv_matrix, i, cycle):
    """Returns sections of letters back to original position."""
    temp_word = ""
    i = cycle - 1 - i
    section_len = len(ciphertext) // len(inv_matrix[i % len(inv_matrix)])
    for k in range(len(inv_matrix[i % len(inv_matrix)])):
        temp_word += ciphertext[
            section_len * inv_matrix[i % len(inv_matrix)][k]: section_len * \
                inv_matrix[i % len(inv_matrix)][k] + section_len]
    ciphertext = temp_word
    return ciphertext


def _transposition(ciphertext, code_order, i, cycle):
    """Tranposes the text."""
    # Since the letters are from a 2D array, rearranging the order will \
    # result in different code list index numbers
    temp_word = ""
    code_len = len(code_order[i % len(code_order)])
    rows = len(ciphertext) // code_len
    for k in range(code_len):
        for j in range(rows):
            temp = j * code_len + code_order[i % len(code_order)].index(k)
            temp_word += ciphertext[temp]
    ciphertext = temp_word
    return ciphertext


def _back_transposition(ciphertext, code_order, i, cycle):
    """Transposes the letters back to the original position."""
    temp_word = ""
    code_len = len(code_order[(i) % len(code_order)])
    rows = len(ciphertext) // code_len
    i = cycle - 1 - i
    for j in range(rows):
        for k in range(code_len):
            temp_word += ciphertext[j + code_order[
                i % len(code_order)][k] * rows]
    ciphertext = temp_word
    return ciphertext


def _stretch_codes(codes, salt):
    """
    Key stretching: turns the three pass codes into three new 12-character
    codes with scrypt. scrypt is deliberately slow and needs a lot of
    memory, so every guess of the pass codes costs an attacker the same.
    The salt (random letters at the start of each message) gives every
    message its own stretched codes, so guesses cannot be worked out in
    advance and reused.
    """
    key = hashlib.scrypt("\n".join(codes).encode(), salt=salt.encode(),
                         n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P,
                         maxmem=256 * 1024 * 1024, dklen=64)
    numbers = _hash_numbers(key)
    # Numbers of 245 and above are skipped, so every character is equally
    # likely
    limit = 256 - 256 % REFERENCE_LEN
    stretched = ""
    while len(stretched) < 36:
        number = next(numbers)
        if number < limit:
            stretched += REFERENCE_LIST[number % REFERENCE_LEN]
    return [stretched[0:12], stretched[12:24], stretched[24:36]]


def encrypt(codes, plaintext):
    """Encrypts the given plaintext with the given codes."""
    # Key stretching (version 2): a new random salt for every message. All
    # the secret settings below come from the stretched codes
    salt = "".join(choice(CODE_LETTER) for _ in range(SALT_LEN))
    codes = _stretch_codes(codes, salt)

    # Initialises codes
    code1, code2, code3 = codes
    code_reference, code_order5, code_order6, code_order24, \
    code_a, code_b, code_order5_inv, code_order6_inv, code_order24_inv, \
    extra_cycle = _rearrangement(code1, code2, code3)
    # The cycle number is varailbe with a numer between 12 and 60
    # The cycle number is variable so that thelst last code reference used \
    # in the cipher is not known
    cycle = 12 + extra_cycle

    # Secret alphabets for the keyed substitution, the Playfair square and
    # the ADFGVX square
    substitution_alphabet = _keyed_alphabet(codes, "substitution")
    playfair_square = _keyed_alphabet(codes, "playfair")
    adfgvx_square = _keyed_alphabet(codes, "adfgvx", CODE_LIST)
    # Secret rotor wirings, and secret starting positions for every round
    rotors = [_keyed_alphabet(codes, f"rotor {r + 1}", list(range(49)))
              for r in range(ROTOR_COUNT)]
    rotor_starts = _keyed_numbers(codes, "rotor starts", ROTOR_COUNT * cycle)
    # Secret Hill matrix and its inverse
    hill_matrix, hill_matrix_inv = _keyed_hill_matrices(codes)

    # Converts to uppercase, substitutes spaces and removes invalid characters
    ciphertext = plaintext.upper()
    ciphertext = _substitute(ciphertext)

    # Adds a check value, so that decryption can tell whether the pass codes
    # are right and the message has not been changed
    ciphertext += _check_value(codes, ciphertext)

    # Adds a space character and then random characters as needed until
    # there is a multiple of 10 characters
    ciphertext = _add_random(ciphertext)

    for i in range(cycle):
        # A. Performs a Vigenere / Bellaso cipher
        # (digit by digit in version 2, unlike the mod 49 chain addition)
        ciphertext = _vigenere(ciphertext, code_reference, i, cycle,
                               digitwise=True)

        # A2. Keyed substitution (version 2)
        ciphertext = _keyed_substitution(ciphertext, substitution_alphabet)

        # B. Rearranges a group of letters
        ciphertext = _rearrange(ciphertext, code_order5, i, cycle)

        # C. Groups odd and even letters
        ciphertext = _odds_evens(ciphertext, code_a, i)

        # D. Adds adjacent letters
        ciphertext = _chain_addition(ciphertext, code_b, code_a, i)

        # E. Reversal of word
        ciphertext = _reversal(ciphertext)

        # F. Rearranges sections
        ciphertext = _group_rearrange(ciphertext, code_order5, i)

        # F2. Playfair cipher on pairs of characters (version 2)
        ciphertext = _playfair(ciphertext, playfair_square)

    # G. Adds 2 random characters for every 10 charactrs in the message
    ciphertext = _add_two_random(ciphertext)

    # H. Converts message into the 2D AMNVWXZ array letters
    # (using the secret keyed square in version 2)
    ciphertext = _2D_array(ciphertext, adfgvx_square)

    for i in range(cycle):

        # I. Transposition with rearrangement of columns
        ciphertext = _transposition(ciphertext, code_order6, i, cycle)

        # J. Reversal of word
        ciphertext = _reversal(ciphertext)

        # K. Peferms a Hill function
        ciphertext = _hill_function(ciphertext, square=adfgvx_square,
                                    matrix=hill_matrix,
                                    matrix_inv=hill_matrix_inv)

        # L. Rearranges a group of letters
        ciphertext = _rearrange(ciphertext, code_order6, i, cycle)

        # M. Rearranges sections
        ciphertext = _group_rearrange(ciphertext, code_order24, i)

        # N. Adds adjacent letters
        ciphertext = _chain_addition(ciphertext, code_a, code_b, i, True,
                                     adfgvx_square)

        # O. Groups odd and even letters
        ciphertext = _odds_evens(ciphertext, code_a, i)

        # P. Rearranges a group of letters
        ciphertext = _rearrange(ciphertext, code_order24, i, cycle)

        # Q. Rearranges sections
        ciphertext = _group_rearrange(ciphertext, code_order6, i)

        # R. Performs a Vigenere / Bellaso cipher
        # (letter by letter in version 2, unlike the mod 49 Hill and chain)
        ciphertext = _bellaso(ciphertext, code_reference, i, cycle,
                              digitwise=True, square=adfgvx_square)

        # R2. Enigma-style rotor cipher on pairs of letters (version 2)
        starts = rotor_starts[ROTOR_COUNT * i: ROTOR_COUNT * (i + 1)]
        ciphertext = _rotor(ciphertext, rotors, starts, adfgvx_square)

    # S0. Puts the salt at the front (version 2), so decryption can repeat
    # the key stretching. The salt does not need to be secret
    ciphertext = salt + ciphertext

    # S. Adds one space for every five characters
    ciphertext = _adds_spaces(ciphertext)

    return ciphertext


def decrypt(codes, ciphertext, version=2):
    """
    Decrypts the given ciphertext with the given codes.
    Use version=1 for messages made with version 1 of the cipher.
    For version 2 the codes must already be stretched and the salt removed
    from the front of the message: decrypt_and_verify() does both.
    """
    # Initialises codes
    code1, code2, code3 = codes
    code_reference, code_order5, code_order6, code_order24, \
    code_a, code_b, code_order5_inv, code_order6_inv, code_order24_inv, \
    extra_cycle = _rearrangement(code1, code2, code3)
    cycle = 12 + extra_cycle

    # Secret alphabets for the keyed substitution and the Playfair square
    substitution_alphabet = _keyed_alphabet(codes, "substitution")
    playfair_square = _keyed_alphabet(codes, "playfair")
    # Version 2 uses a secret keyed ADFGVX square and Hill matrix; version 1
    # uses the fixed ones
    if version >= 2:
        adfgvx_square = _keyed_alphabet(codes, "adfgvx", CODE_LIST)
        hill_matrix, hill_matrix_inv = _keyed_hill_matrices(codes)
    else:
        adfgvx_square = CODE_LIST
        hill_matrix, hill_matrix_inv = HILL_MATRIX, HILL_MATRIX_INV
    # Secret rotor wirings, and secret starting positions for every round
    rotors = [_keyed_alphabet(codes, f"rotor {r + 1}", list(range(49)))
              for r in range(ROTOR_COUNT)]
    rotor_starts = _keyed_numbers(codes, "rotor starts", ROTOR_COUNT * cycle)

    # S. Removes spaces from encypted message
    ciphertext = _substitute(ciphertext, spaces=False)

    for i in range(cycle):

        # R2. Reverses the rotor cipher (version 2), using the rotor
        # starting positions of the matching encryption round
        if version >= 2:
            round_number = cycle - 1 - i
            starts = rotor_starts[ROTOR_COUNT * round_number:
                                  ROTOR_COUNT * (round_number + 1)]
            ciphertext = _rotor(ciphertext, rotors, starts, adfgvx_square,
                                True)

        # R. Performs a Vigenere / Bellaso cipher
        ciphertext = _bellaso(ciphertext, code_reference, i, cycle, True,
                              digitwise=version >= 2, square=adfgvx_square)

        # Q. Rearranges sections
        ciphertext = _group_back(ciphertext, code_order6_inv, i, cycle)

        # P. Rearranges a group of letters
        ciphertext = _rearrange(ciphertext, code_order24_inv, i, cycle, True)

        # O. Groups back odd and even letters
        ciphertext = _back_odd_evens(ciphertext, code_a, i, cycle)

        # N. Subtracts adjacent letters
        ciphertext = _chain_sub(ciphertext, code_a, code_b, i, cycle, True,
                                adfgvx_square)

        # M. Rearranges a group of letters
        ciphertext = _group_back(ciphertext, code_order24_inv, i, cycle)

        # L. Rearranges a group of letters
        ciphertext = _rearrange(ciphertext, code_order6_inv, i, cycle, True)

        # K. Performs an inverse Hill function
        ciphertext = _hill_function(ciphertext, True, adfgvx_square,
                                    hill_matrix, hill_matrix_inv)

        # J. Reversal of word
        ciphertext = _reversal(ciphertext)

        # I. Transposition with rearrangement of columns
        ciphertext = _back_transposition(ciphertext, code_order6, i, cycle)

    # H. Returns message from 2D array AMNVWXZ letters
    ciphertext = _retrun_from_array(ciphertext, adfgvx_square)

    # G. Removes added random letters
    ciphertext = _remove_two_random(ciphertext)

    for i in range(cycle):

        # F2. Reverses the Playfair cipher (version 2)
        if version >= 2:
            ciphertext = _playfair(ciphertext, playfair_square, True)

        # F. Rearranges a group of letters
        ciphertext = _group_back(ciphertext, code_order5_inv, i, cycle)

        # E. Reversal of word
        ciphertext = _reversal(ciphertext)

        # D. Subtracts adjacent letters
        ciphertext = _chain_sub(ciphertext, code_b, code_a, i, cycle)

        # C. Groups back odd and even letters
        ciphertext = _back_odd_evens(ciphertext, code_a, i, cycle)

        # B. Rearranges a group of letters
        ciphertext = _rearrange(ciphertext, code_order5_inv, i, cycle, True)

        # A2. Reverses the keyed substitution (version 2)
        if version >= 2:
            ciphertext = _keyed_substitution(ciphertext,
                                             substitution_alphabet, True)

        # A. Performs a Vigenere / Bellaso cipher
        ciphertext = _vigenere(ciphertext, code_reference, i, cycle, True,
                               digitwise=version >= 2)

    # Converts space character for a space again
    ciphertext = _reinstate_space(ciphertext)
    plaintext = ciphertext

    return plaintext


def decrypt_and_verify(codes, ciphertext):
    """
    Decrypts the ciphertext and checks the check value.
    Tries version 2 first, then version 1, as the check value shows which
    version made the message.
    Returns the message, whether the check value was correct and the version.
    If neither version is correct, the version 1 decrypted text is returned.
    """
    letters = _substitute(ciphertext, spaces=False)
    for version in (2, 1):
        if version == 2:
            # Version 2 messages start with the salt. The pass codes are
            # stretched with it before the rest is decrypted
            salt, body = letters[:SALT_LEN], letters[SALT_LEN:]
            if not body:
                continue
            key_codes = _stretch_codes(codes, salt)
        else:
            body, key_codes = letters, codes
        decrypted = decrypt(key_codes, body, version)
        # Spaces were '?' when the check value was made. The check value and
        # the random padding never contain '?', so the last one marks the
        # start of the padding
        text = decrypted.replace(" ", "?")
        end = text.rfind("?")
        message = text[:end - CHECK_LEN]
        check = text[end - CHECK_LEN:end]
        if end >= CHECK_LEN and \
                hmac.compare_digest(check, _check_value(key_codes, message)):
            return _reinstate_space(message), True, version
    # Older version 1 messages have no check value, so the version 1 text
    # is shown in case the message came from one of those
    return decrypted, False, 1


def read_text_file(path):
    """
    Reads a text file. Tries UTF-8 first, then the usual Windows encoding,
    so files saved by Notepad, Word (as .txt) and most editors can be read.
    """
    with open(path, "rb") as file:
        data = file.read()
    for encoding in ("utf-8-sig", "cp1252"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            pass
    return data.decode("latin-1")


def write_text_file(path, text):
    """Saves text to a file (UTF-8)."""
    with open(path, "w", encoding="utf-8") as file:
        file.write(text + "\n")


def prepare_file_text(text):
    """
    Gets the text of a file ready to encrypt. Line breaks and tabs become
    spaces, and characters that cannot be encrypted (including '?') are
    left out. Returns the text and how many characters were left out.
    """
    text = text.upper()
    for line_break in ("\r\n", "\n", "\r", "\t"):
        text = text.replace(line_break, " ")
    kept = ""
    left_out = 0
    for c in text.strip():
        if c == " " or (c in REFERENCE_LIST and c != "?"):
            kept += c
        else:
            left_out += 1
    return kept, left_out


def _clean_path(path):
    """Removes spaces and the quotes that Windows "Copy as path" adds."""
    return os.path.expanduser(path.strip().strip('"').strip("'"))


def _default_output(path, ending):
    """Suggests a file name to save to, e.g. letter.txt -> letter_encrypted.txt"""
    root, extension = os.path.splitext(path)
    if ending == "_decrypted" and root.endswith("_encrypted"):
        root = root[:-len("_encrypted")]
    return root + ending + (extension or ".txt")


def ask_file_to_read(prompt):
    """
    Asks for a file until it can be read.
    Returns the file name and its text, or None if the user goes back.
    """
    while True:
        path = _clean_path(input(prompt))
        if path.lower() == "b":
            return None
        if not path:
            continue
        try:
            return path, read_text_file(path)
        except OSError as error:
            print(f"That file could not be opened ({error.strerror or error})."
                  " Check the name and try again, or type `b` to go back.")


def ask_file_to_save(text, default_path):
    """
    Asks where to save the text and saves it. An existing file is only
    replaced if the user agrees.
    """
    while True:
        path = _clean_path(input("\nType the name of the file to save to "
                                 f"(press Enter for {default_path}): "))
        if not path:
            path = default_path
        if os.path.exists(path):
            answer = input("That file already exists. Type `y` to replace it, "
                           "or press Enter to choose another name: ")
            if answer.strip().lower() != "y":
                continue
        try:
            write_text_file(path, text)
            print(f"Saved to {os.path.abspath(path)}")
            return path
        except OSError as error:
            print(f"That file could not be saved ({error.strerror or error})."
                  " Try another name.")


def choose_codes():
    """
    Asks whether to type your own pass codes or have random ones made.
    Returns the codes, None to go back, or "q" to quit.
    """
    while True:
        print(HELP_ENCRYPT)
        option = input().strip().lower()
        if option == "autocode":
            return autocode()
        elif option == "owncode":
            codes = owncode(new_codes=True)
            if codes is not None:
                return codes
        elif option == "b":
            return None
        elif option == "q":
            return "q"
        else:
            print("\nInvalid syntax.")


def encrypt_file_menu():
    """Encrypts a text file and saves the result to a file."""
    while True:
        chosen = ask_file_to_read("\nType the name of the text file to "
                                  "encrypt (or `b` to go back): ")
        if chosen is None:
            return
        path, text = chosen
        plaintext, left_out = prepare_file_text(text)
        if not plaintext:
            print("The file has no characters that can be encrypted.")
        elif len(plaintext) > MAX_LENGTH:
            print(f"The file has {len(plaintext):,} characters that can be "
                  f"encrypted. The limit is {MAX_LENGTH:,}.")
        else:
            break
    print(f"\nRead {len(plaintext):,} characters from the file.")
    if left_out:
        print(f"{left_out:,} characters (such as punctuation) cannot be "
              "encrypted and were left out. Line breaks became spaces.")
    codes = choose_codes()
    if codes == "q" or codes is None:
        return codes
    encrypted = encrypt(codes, plaintext)
    ask_file_to_save(encrypted, _default_output(path, "_encrypted"))


def decrypt_file_menu():
    """Decrypts a text file and saves the result to a file."""
    while True:
        chosen = ask_file_to_read("\nType the name of the file to decrypt "
                                  "(or `b` to go back): ")
        if chosen is None:
            return
        path, text = chosen
        encrypted = text.strip().upper()
        if validdate_message(encrypted):
            break
        print("That file does not contain an encrypted message.")
    decrypted, verified, version = decrypt_and_verify(owncode(), encrypted)
    if verified:
        if version == 1:
            print("\n(This message was made with version 1.)")
        print("\nThe message was decrypted and checked.")
    else:
        print("\nWarning: this message could not be checked. Either a pass "
              "code is wrong, the message has been changed, or it was made "
              "with an older copy of the program that had no check.")
        answer = input("Type `y` to save the decrypted text anyway, or "
                       "press Enter to skip: ")
        if answer.strip().lower() != "y":
            return
    ask_file_to_save(decrypted, _default_output(path, "_decrypted"))


def test():
    """Automatically checks whether the program is working correctly"""
    # Use autocode or input your own code
    codes = autocode()
    #codes = ["^^^^^^^^^^^T", "^^^^^^^^^^T^", "^^^^^^^^^T^^"]
    # Only use valid uppercase characters for this test
    plaintext = 'HELLO WORLD!'
    ciphertext = encrypt(codes, plaintext)
    decrypted_plaintext, verified, version = \
        decrypt_and_verify(codes, ciphertext)
    print(decrypted_plaintext)
    if verified and version == 2 and plaintext == decrypted_plaintext:
        print("Correct encryption")
    else:
        print("Wrong encryption")


def main():
    """The starting point of the program."""
    # Unblock the test() function, to quickly check the program
    #test()
    #return

    # Runs the main menu
    while True:
        print(HELP)
        user_input = input().strip().lower()
        if user_input == "encrypt":
            codes = choose_codes()
            if codes == "q":
                return
            if codes is not None:
                encrypted = encrypt(codes, setplaintext())
                print(f"\nYour encrypted message is:\n{encrypted}")
        elif user_input == "encryptfile":
            if encrypt_file_menu() == "q":
                return
        elif user_input == "decryptfile":
            decrypt_file_menu()
        elif user_input == "decrypt":
            decrypted, verified, version = \
                decrypt_and_verify(owncode(), setencryptedtext())
            if verified:
                if version == 1:
                    print("\n(This message was made with version 1.)")
                print(f"\nYour decrypted message is:\n{decrypted}")
            else:
                print("\nWarning: this message could not be checked. Either "
                      "a pass code is wrong, the message has been changed, or "
                      "it was made with an older copy of the program that "
                      "had no check.\nThe decrypted text (as version 1) "
                      f"is:\n{decrypted}")
        elif user_input == "readme":
            print(README)
        elif user_input == "q":
            break
        else:
            print("\nInvalid syntax.")


if __name__ == "__main__":
    main()