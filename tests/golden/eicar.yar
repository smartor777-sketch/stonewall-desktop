rule EICAR_Test_File_Ascii {
  meta:
    name = "EICAR_Test_File"
  strings:
    $h = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
  condition:
    $h
}
