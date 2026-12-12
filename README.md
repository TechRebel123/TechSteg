# TechSteg

TechSteg is a Python tool for hiding messages and files inside PNG
images. It uses image steganography to place hidden data inside an
image, and password-based encryption can be used to protect the data
before it is hidden.

## Features

-   Hide a message or file inside a PNG image.
-   Extract hidden data from a PNG image.
-   Protect hidden data with password-based encryption.
-   Save newly created stego images and extracted files in separate
    folders.
-   Keep the original carrier image unchanged.

## How to use

Run the program:

``` bash
python main.py
```

Follow the menu prompts to choose whether you want to hide data in an
image or extract data from an image.

When hiding data, select a PNG image to use as the carrier, provide the
message or file you want to hide, and follow the prompts for encryption.

When extracting data, select the PNG image containing the hidden data
and follow the prompts. If the data was encrypted, enter the correct
password to recover it.

## Image steganography workflow (PNG)

**Hiding data**

1.  Start the program and choose the image steganography option.
2.  Choose the option to hide data.
3.  Select a PNG image as the carrier.
4.  Enter a message or choose a file to hide.
5.  Choose whether to protect the data with a password.
6.  The program embeds the data into the image and saves the new image
    in the output folder.

**Extracting data**

1.  Start the program and choose the image steganography option.
2.  Choose the option to extract data.
3.  Select the PNG image that contains the hidden data.
4.  If the data is password-protected, enter its password.
5.  The recovered message or file is saved in the extracted folder.

Use PNG images for this workflow. Avoid converting the stego image to
another format or editing and re-saving it, as doing so can damage or
remove the hidden data.

## Installation

Make sure Python is installed, then install the project dependencies:

``` bash
pip install -r requirements.txt
```

Start the tool with:

``` bash
python main.py
```
