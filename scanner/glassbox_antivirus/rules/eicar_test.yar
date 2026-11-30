// Правило для самопроверки сканера на безопасном тестовом файле EICAR.
// Сюда же, в папку local_rules, можно класть свои правила (*.yar).

rule Test_EICAR_File
{
    meta:
        description = "Безопасный тестовый файл EICAR (проверка работы сканера)"
        score = 100

    strings:
        $head = { 58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34 28 50 5E 29 37 43 43 29 37 7D 24 }
        $name = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"

    condition:
        $head at 0 and $name
}
