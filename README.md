# PassContainer
Password manager program PassContainer v. 1.0

PASSCONTAINER


PassContainer is a password manager that uses a strong and complex encryption system to protect passwords. The program is currently in the testing phase, and not all of its functions work yet, but the actual encryption works and is safe to use. The program uses the SHA-512 algorithm and salt to protect usernames and passwords. However, this is only part of the security measures, as the real hashed username and password can be hidden in a pool of fake usernames and passwords. After logging in, the user can use his/her own second password to decrypt the actual encryption, this second password is not saved anywhere. The encryption uses the AES block encryption method together with the PBKDF2 derivative function.


HOW TO USE PASSCONTAINER


1. Select "Account" -> "Generate random hash" and enter the number of how many fake accounts you want to create. This will create your chosen number of fake accounts in a JSON file containing usernames and passwords.

2. Select "Account" -> "Add user" to add new user. Use a password between 8 and 28 characters.

3. Save the user names and passwords you want in the program.

4. Enter a three-character personal code in the text field in the upper right corner of the screen. Remember this code, because without it you won't be able to open the encryption later.

5. Select "File" -> "Save". Choose where you want to save the encrypted password container.

6. You can now create more fake accounts from "Generate random hash" to hide your real account better.

7. You can also select "Account" -> "Generate fake password container" to create fake password containers next to the real one. The more you create fake password containers and usernames, the harder it is for an attacker to figure out your real account and the location of your passwords.


KNOWN BUGS


"Change username" and "change password" do not work at the moment. Don't use them.


Required OS installations:

• Python

Required libraries:

• PyCryptodome
• hashlib
• secrets

© Data Animal 2025
