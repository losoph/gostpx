package icons

import _ "embed"

//go:embed on.ico
var IconOn []byte

//go:embed off.ico
var IconOff []byte

//go:embed broken.ico
var IconBroken []byte

//go:embed error.ico
var IconError []byte

//go:embed connecting.ico
var IconConnecting []byte

//go:embed no_network.ico
var IconNoNetwork []byte
