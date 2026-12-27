rule VigilTestMarker {
    strings:
        $a = "VIGIL{" ascii
    condition:
        $a
}
