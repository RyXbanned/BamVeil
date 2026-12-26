rule D1 {
    strings:
        $a1 = "AutoClicker" nocase ascii wide
        $a2 = "Click Interval" nocase ascii wide
        $a3 = "Start Clicking" nocase ascii wide
        $a4 = "Stop Clicking" nocase ascii wide
        $a6 = "mouse_event" nocase ascii wide
        $a7 = "Silent Aim" nocase ascii wide
        $a8 = "Aim Assist" nocase ascii wide
    condition:
        uint16(0) == 0x5A4D and 3 of them
}

rule D2 {
    strings:
        $dotnet1 = "mscorlib" ascii wide
        $dotnet2 = "System.Windows.Forms" ascii wide
        $dotnet3 = "System.Threading" ascii wide
        $dotnet4 = "System.Reflection" ascii wide
        $dotnet5 = "System.Runtime.InteropServices" ascii wide

        $input1 = "SendInput" ascii wide
        $input2 = "mouse_event" ascii wide
        $input3 = "SetCursorPos" ascii wide
        $input4 = "keybd_event" ascii wide

        $click1 = "AutoClicker" ascii wide
        $click3 = "MouseClicker" ascii wide
        $click4 = "ClickInterval" ascii wide
        $click5 = "StartClicking" ascii wide
        $click6 = "ClicksPerSecond" ascii wide

    condition:
        uint16(0) == 0x5A4D and (1 of ($dotnet*)) and (1 of ($input*)) and (1 of ($click*))
}

rule D3 {
    strings:
        $a1 = "penis.dll" nocase ascii wide
        $a2 = "[!] Github: https://github.com/JohnXina-spec" nocase ascii wide
        $a3 = ".vapeclientT" nocase ascii wide
        $a4 = "(JLcn/gov/vape/util/jvmti/ClassLoadHook;)I" nocase ascii wide
        $a5 = "net/ccbluex/liquidbounce/UT" nocase ascii wide
        $a6 = "nick/AugustusClassLoader.class" nocase ascii wide
        $a7 = "com/riseclient/Main.class" nocase ascii wide
        $a8 = "slinky_library.dll" nocase ascii wide
        $a9 = "assets/minecraft/haru/img/clickgui/PK" nocase ascii wide
        $a10 = "assets/minecraft/sakura/sound/welcome.mp3" nocase ascii wide
        $a11 = "VROOMCLICKER" nocase ascii wide
        $a12 = "C:\\Users\\hyeox\\Desktop\\imgui-master\\examples\\example_win32_directx9\\Release\\icetea_dx9_final.pdb" nocase ascii wide
        $a13 = "Set autoclicker toggle key (It's can be a mouse button) -> " nocase ascii wide
        $a14 = "www.koid.es" nocase ascii wide
        $a15 = "vape.gg" nocase ascii wide
        $a16 = "C:\\Users\\DeathZ\\source\\repos\\StarDLL\\x64\\Release\\MoonDLL.pdb" nocase ascii wide
        $a17 = "DopeClicker" nocase ascii wide
        $a18 = "C:\\Users\\mella\\source\\repos\\Fox v2\\x64\\Release\\Fox.pdb" nocase ascii wide
        $a19 = "Cracked by Kangaroo" nocase ascii wide
        $a20 = "Sapphire LITE Clicker" nocase ascii wide
        $a21 = "dream-injector" nocase ascii wide
        $a22 = "Exodus.codes" nocase ascii wide
        $b1 = "slinky.gg" nocase ascii wide
        $b2 = "slinkyhook.dll" nocase ascii wide
        $b3 = "[!] Failed to find Vape jar" nocase ascii wide
        $b4 = "Vape Launcher" nocase ascii wide
        $b5 = "C:\\Users\\PC\\Desktop\\Cleaner-main\\obj\\x64\\Release\\WindowsFormsApp3.pdb" nocase ascii wide
        $b6 = "discord.gg/advantages" nocase ascii wide
        $b7 = "String cleaner" nocase ascii wide
        $b8 = "Open Minecraft, then try again." nocase ascii wide
        $b9 = "The clicker code was done by Nightbot. I skidded it :)" nocase ascii wide
        $b10 = "PE injector" nocase ascii wide
        $b11 = "name=\"SparkCrack.exe\"" nocase ascii wide
        $b12 = "starlight v1.0" nocase ascii wide
        $b13 = "Striker.exe" nocase ascii wide
        $b14 = "Monolith Lite" nocase ascii wide
        $b15 = "B.fagg0t0" nocase ascii wide
        $b16 = "B.fag0" nocase ascii wide
        $b17 = ".fag1" nocase ascii wide
        $b18 = "C:\\Users\\Daniel\\Desktop\\client-top\\x64\\Release\\top-external.pdb" nocase ascii wide
        $b19 = "C:\\Users\\Daniel\\Desktop\\client-top\\x64\\Release\\top-internal.pdb" nocase ascii wide
        $b20 = "UNICORN CLIENT" nocase ascii wide
        $b21 = "Adding delay to Minecraft" nocase ascii wide
        $b22 = "rightClickChk.BackgroundImage" nocase ascii wide
        $b23 = "UwU Client" nocase ascii wide
        $b24 = "lithiumclient.wtf" nocase ascii wide
        $b29 = "Jitter Click" nocase ascii wide
        $b30 = "Butterfly Click" nocase ascii wide
        $c1 = "breeze.rip" nocase ascii wide
        $c2 = "breeze.dll" nocase ascii wide
        $c3 = "Failed injecting dll" nocase ascii wide
        $c4 = "Breeze.InjectScreen" nocase ascii wide
        $c5 = "C:\\Users\\Hve\\Desktop\\keyser-cleaner\\x64\\Release\\keyser-cleaner.pdb" nocase ascii wide
        $d1 = "del /q /f /s %TEMP%\\*" nocase ascii wide
        $d2 = "del /q /f /s C:\\Windows\\Temp\\*" nocase ascii wide
        $d3 = "del /q /f /s C:\\Windows\\Prefetch\\*" nocase ascii wide
        $d4 = "for /d %%p in (%TEMP%\\*) do rd /s /q" nocase ascii wide
        $d5 = "Clear-RecycleBin -Force" nocase ascii wide
        $d6 = "ipconfig /flushdns" nocase ascii wide
        $d7 = "net stop wuauserv" nocase ascii wide
        $d8 = "del /q /f /s C:\\Windows\\SoftwareDistribution\\Download\\*" nocase ascii wide
        $d9 = "del /q /f /s \"%LOCALAPPDATA%\\Microsoft\\Windows\\WER\\*\"" nocase ascii wide
        $d10 = "del /q /f /s \"C:\\ProgramData\\Microsoft\\Windows\\WER\\*\"" nocase ascii wide
        $d11 = "del /q /f /s \"%LOCALAPPDATA%\\Microsoft\\Windows\\Explorer\\thumbcache_*.db\"" nocase ascii wide
        $d12 = "rd /s /q C:\\Windows.old" nocase ascii wide
        $d13 = "C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\DeliveryOptimization\\Cache\\*" nocase ascii wide
        $d14 = "del /q /f /s C:\\Windows\\Logs\\CBS\\*" nocase ascii wide
        $d15 = "del /q /f /s C:\\Windows\\Logs\\DISM\\*" nocase ascii wide
        $d16 = "wevtutil cl" nocase ascii wide
        $d17 = "cleanmgr /sagerun:1" nocase ascii wide
        $d18 = "7TH CLICKER" nocase ascii wide
        $d19 = "PEx64-Injector" nocase ascii wide
        $d20 = "c:\\users\\cloudbuild\\337244\\sdk\\nal\\src\\winnt_wdm\\driver\\objfre_wnet_AMD64\\amd64\\iqvw64e.pdb" nocase ascii wide
        $d21 = "C:\\Users\\maxou\\source\\repos\\susano\\bin\\Release\\Loader.pdb" nocase ascii wide
        $d22 = "c:\\users\\cloudbuild\\337244\\sdk\\nal\\src\\winnt_wdm\\driver\\windriverpci_i.c" nocase ascii wide
    condition:
        uint16(0) == 0x5A4D and any of them
}

rule D4 {
    strings:
        $mem1 = "ReadProcessMemory" ascii wide
        $mem2 = "WriteProcessMemory" ascii wide
        $cheat1 = "aimbot" nocase ascii wide
        $cheat2 = "wallhack" nocase ascii wide
        $cheat3 = "triggerbot" nocase ascii wide
        $cheat4 = "speedhack" nocase ascii wide
        $cheat5 = "noclip" nocase ascii wide
        $cheat6 = "godmode" nocase ascii wide
        $cheat7 = "bhop" nocase ascii wide
        $cheat8 = "killaura" nocase ascii wide
        $cheat9 = "no recoil" nocase ascii wide
        $cheat10 = "fly hack" nocase ascii wide
        $cheat11 = "aimassist" nocase ascii wide
    condition:
        uint16(0) == 0x5A4D and
        filesize < 30000KB and
        pe.number_of_signatures == 0 and
        1 of ($mem*) and 2 of ($cheat*)
}

rule D5 {
    strings:
        $s1 = "autoclicking" ascii nocase
        $s2 = "autoclick" ascii nocase
        $s3 = "norecoil" ascii nocase
        $s4 = "aimbot" ascii nocase
        $s5 = "softaim" ascii nocase
        $s6 = "Process Hollowing" ascii nocase
        $a1 = "SilentAim" ascii nocase
        $a2 = "Wallhack" ascii nocase
        $a3 = "EspBox" ascii nocase
        $a4 = "TriggerBot" ascii nocase
        $a5 = "NoSpread" ascii nocase
        $a6 = "SpinBot" ascii nocase
        $a7 = "inject code" ascii nocase
        $a8 = "inject file" ascii nocase
    condition:
        uint16(0) == 0x5A4D and any of them
}

rule D6 {
    strings:
        $a = "clicker" nocase ascii wide
        $b = "autoclick" nocase ascii wide
        $d = "String Cleaner" nocase ascii wide
        $e = "double_click" nocase ascii wide
        $f = "Jitter Click" nocase ascii wide
        $g = "Butterfly Click" nocase ascii wide
    condition:
        pe.is_pe and any of them
}

rule Packed {
    condition:
        uint16(0) == 0x5A4D and
        math.entropy(0, filesize) > 7.5 and
        hash.sha1(0, filesize) != "cb704d2e8df80fd3500a5b817966dc262d80ddb8" and
        not for any sig in pe.signatures : (sig.subject contains "Inspect Element Ltd") and
        for any s in pe.sections : (
            s.name == ".upx" or
            s.name == "UPX0" or
            s.name == "UPX1" or
            s.name == ".packed" or
            s.name == ".themida" or
            s.name == ".vmp" or
            s.name == ".vmp0" or
            s.name == ".vmp1" or
            s.name == ".vmp2" or
            s.name == ".vlizer"
        )
}

rule Injector {
    strings:
        $alloc = "VirtualAllocEx" ascii wide
        $write = "WriteProcessMemory" ascii wide
        $remote = "CreateRemoteThread" ascii wide
        $open = "OpenProcess" ascii wide
        $rtlthread = "RtlCreateUserThread" ascii wide
        $ntthread = "NtCreateThreadEx" ascii wide
        $protex = "VirtualProtectEx" ascii wide
        $unmap = "NtUnmapViewOfSection" ascii wide
        $word1 = "inject" nocase ascii wide
        $word2 = "injected" nocase ascii wide
        $word3 = "injecting" nocase ascii wide
        $word4 = "dll injection" nocase ascii wide
        $word5 = "manual map" nocase ascii wide
    condition:
        uint16(0) == 0x5A4D and
        filesize < 100KB and
        pe.number_of_signatures == 0 and
        (
            ($alloc and $write and $open and ($remote or $rtlthread or $ntthread)) or
            ($unmap and $write and $protex and $open) or
            ($alloc and $write and 1 of ($word*))
        )
}

rule Imgui {
    strings:
        $imgui1 = "ImGui" ascii wide
        $imgui2 = "imgui.ini" ascii wide
        $imgui3 = "Dear ImGui" ascii wide
        $hook1 = "MinHook" ascii wide
        $hook2 = "MH_CreateHook" ascii wide
        $hook3 = "MH_EnableHook" ascii wide
        $hook4 = "DetourTransactionBegin" ascii wide
        $hook5 = "kiero" ascii wide
    condition:
        uint16(0) == 0x5A4D and
        filesize < 30000KB and
        pe.number_of_signatures == 0 and
        1 of ($imgui*) and 1 of ($hook*)
}

rule HighEntropy {
    condition:
        uint16(0) == 0x5A4D and
        filesize > 500KB and filesize < 80000KB and
        math.entropy(0, filesize) >= 7.5
}

