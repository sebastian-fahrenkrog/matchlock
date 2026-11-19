package policy

// htmlNamedEntities maps a rune to the named HTML entities (without the
// surrounding & and ;) an escaper may write it as. It holds every HTML5 name of
// the ASCII punctuation characters -- PHP's htmlentities with ENT_HTML5 names
// all of them (&equals; &plus; &percnt; &sol; &bsol; ...) -- and of the Latin-1
// block, plus the typographic characters a pasted password can contain. Aliases
// are included because escapers disagree on which name to emit (PHP writes
// &lbrack; but &rsqb;, &half; rather than &frac12;). Runes outside this table are
// still matched in their numeric forms. The space is listed as &nbsp; because
// some templates rewrite it that way.
var htmlNamedEntities = buildHTMLNamedEntities()

func buildHTMLNamedEntities() map[rune][]string {
	m := map[rune][]string{
		'\t': {"Tab"}, '\n': {"NewLine"}, ' ': {"nbsp"},
		'!': {"excl"}, '"': {"quot", "QUOT"}, '#': {"num"}, '$': {"dollar"},
		'%': {"percnt"}, '&': {"amp", "AMP"}, '\'': {"apos"}, '(': {"lpar"},
		')': {"rpar"}, '*': {"ast", "midast"}, '+': {"plus"}, ',': {"comma"},
		'.': {"period"}, '/': {"sol"}, ':': {"colon"}, ';': {"semi"},
		'<': {"lt", "LT"}, '=': {"equals"}, '>': {"gt", "GT"}, '?': {"quest"},
		'@': {"commat"}, '[': {"lbrack", "lsqb"}, '\\': {"bsol"},
		']': {"rbrack", "rsqb"}, '^': {"Hat"}, '_': {"lowbar", "UnderBar"},
		'`': {"grave", "DiacriticalGrave"}, '{': {"lbrace", "lcub"},
		'|': {"vert", "verbar", "VerticalLine"}, '}': {"rbrace", "rcub"},

		'€': {"euro"}, '–': {"ndash"}, '—': {"mdash"}, '‘': {"lsquo", "OpenCurlyQuote"},
		'’': {"rsquo", "rsquor", "CloseCurlyQuote"}, '‚': {"sbquo", "lsquor"},
		'“': {"ldquo", "OpenCurlyDoubleQuote"}, '”': {"rdquo", "rdquor", "CloseCurlyDoubleQuote"},
		'„': {"bdquo", "ldquor"}, '•': {"bull", "bullet"}, '…': {"hellip", "mldr"},
		'™': {"trade", "TRADE"}, '‹': {"lsaquo"}, '›': {"rsaquo"}, '†': {"dagger"},
		'‡': {"Dagger", "ddagger"}, '‰': {"permil"}, 'Œ': {"OElig"}, 'œ': {"oelig"},
		'Š': {"Scaron"}, 'š': {"scaron"}, 'Ÿ': {"Yuml"}, 'ƒ': {"fnof"},
	}
	// The Latin-1 block U+00A0..U+00FF in code point order (the HTML 4 names).
	latin1 := []string{
		"nbsp", "iexcl", "cent", "pound", "curren", "yen", "brvbar", "sect",
		"uml", "copy", "ordf", "laquo", "not", "shy", "reg", "macr",
		"deg", "plusmn", "sup2", "sup3", "acute", "micro", "para", "middot",
		"cedil", "sup1", "ordm", "raquo", "frac14", "frac12", "frac34", "iquest",
		"Agrave", "Aacute", "Acirc", "Atilde", "Auml", "Aring", "AElig", "Ccedil",
		"Egrave", "Eacute", "Ecirc", "Euml", "Igrave", "Iacute", "Icirc", "Iuml",
		"ETH", "Ntilde", "Ograve", "Oacute", "Ocirc", "Otilde", "Ouml", "times",
		"Oslash", "Ugrave", "Uacute", "Ucirc", "Uuml", "Yacute", "THORN", "szlig",
		"agrave", "aacute", "acirc", "atilde", "auml", "aring", "aelig", "ccedil",
		"egrave", "eacute", "ecirc", "euml", "igrave", "iacute", "icirc", "iuml",
		"eth", "ntilde", "ograve", "oacute", "ocirc", "otilde", "ouml", "divide",
		"oslash", "ugrave", "uacute", "ucirc", "uuml", "yacute", "thorn", "yuml",
	}
	for i, name := range latin1 {
		m[rune(0xA0+i)] = []string{name}
	}
	// HTML5 aliases within Latin-1.
	for r, names := range map[rune][]string{
		0xA0: {"NonBreakingSpace"}, 0xA8: {"die", "Dot", "DoubleDot"},
		0xA9: {"COPY"}, 0xAE: {"REG", "circledR"}, 0xAF: {"strns"},
		0xB1: {"pm", "PlusMinus"}, 0xB4: {"DiacriticalAcute"},
		0xB7: {"centerdot", "CenterDot"}, 0xB8: {"Cedilla"}, 0xBD: {"half"},
		0xC5: {"angst"}, 0xF7: {"div"},
	} {
		m[r] = append(m[r], names...)
	}
	return m
}
