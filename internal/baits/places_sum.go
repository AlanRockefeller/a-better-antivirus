package baits

// PlacesSHA256 is the SHA-256 of bait-places.txt as this version ships it
// (TestPlacesSHA256 keeps the two in step: change the file, then this). ABA
// uses, installs and fetches only a file that matches it (CheckPlaces). A
// hash isn't the places, so it doesn't make the program look like a
// stealer (see places.go).
const PlacesSHA256 = "d8a14b8159d2b780b13b02612513b833d41508ee8c8ac29c4cad44bd289f298e"
