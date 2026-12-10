using System.Text;

namespace IdbParser.Til;

internal enum TokenKind : byte
{
    End,
    Identifier,
    Number,
    Punct,

    /// <summary>The text inside "@&lt;...&gt;".</summary>
    Location,

    /// <summary>A "#pragma pack" line; Text holds the line.</summary>
    Pragma,
}

internal readonly record struct Token(TokenKind Kind, string Text, int Line, int Column)
{
    public bool Is(string text) => Kind is TokenKind.Punct or TokenKind.Identifier && Text == text;
}

/// <summary>Splits C declarations into tokens; skips comments and preprocessor lines other than #pragma pack.</summary>
internal static class DeclarationLexer
{
    public static List<Token> Tokenize(string text)
    {
        var tokens = new List<Token>();
        int pos = 0, line = 1, lineStart = 0;
        bool atLineStart = true;
        while (pos < text.Length)
        {
            char c = text[pos];
            if (c == '\n')
            {
                pos++;
                line++;
                lineStart = pos;
                atLineStart = true;
                continue;
            }
            if (char.IsWhiteSpace(c))
            {
                pos++;
                continue;
            }
            int column = pos - lineStart + 1;
            if (c == '/' && pos + 1 < text.Length && text[pos + 1] == '/')
            {
                while (pos < text.Length && text[pos] != '\n')
                    pos++;
                continue;
            }
            if (c == '/' && pos + 1 < text.Length && text[pos + 1] == '*')
            {
                int end = text.IndexOf("*/", pos + 2, StringComparison.Ordinal);
                if (end < 0)
                    throw new DeclarationParseException("unterminated comment", line, column);
                for (int i = pos; i < end; i++)
                {
                    if (text[i] == '\n')
                    {
                        line++;
                        lineStart = i + 1;
                    }
                }
                pos = end + 2;
                continue;
            }
            if (c == '#' && atLineStart)
            {
                var directive = new StringBuilder();
                while (pos < text.Length && text[pos] != '\n')
                {
                    if (text[pos] == '\\' && pos + 1 < text.Length && text[pos + 1] == '\n')
                    {
                        pos += 2;
                        line++;
                        lineStart = pos;
                        continue;
                    }
                    directive.Append(text[pos++]);
                }
                string body = directive.ToString(1, directive.Length - 1).Trim();
                if (body.StartsWith("pragma", StringComparison.Ordinal) && body[6..].TrimStart().StartsWith("pack", StringComparison.Ordinal))
                    tokens.Add(new Token(TokenKind.Pragma, body[6..].TrimStart()[4..].Trim(), line, column));
                continue;
            }
            atLineStart = false;
            if (c == '@' && pos + 1 < text.Length && text[pos + 1] == '<')
            {
                int end = text.IndexOf('>', pos + 2);
                if (end < 0)
                    throw new DeclarationParseException("unterminated argument location", line, column);
                tokens.Add(new Token(TokenKind.Location, text[(pos + 2)..end], line, column));
                pos = end + 1;
                continue;
            }
            bool destructor = c == '~' && pos + 1 < text.Length && IsIdentifierStart(text[pos + 1]);
            if (IsIdentifierStart(c) || destructor || (c == '#' && pos + 1 < text.Length && char.IsAsciiDigit(text[pos + 1])))
            {
                int start = pos++;
                while (pos < text.Length)
                {
                    char d = text[pos];
                    if (IsIdentifierPart(d) && !(d == '@' && pos + 1 < text.Length && text[pos + 1] == '<'))
                        pos++;
                    else if (d == ':' && pos + 2 < text.Length && text[pos + 1] == ':' && (IsIdentifierStart(text[pos + 2]) || text[pos + 2] is '~' or '<'))
                        pos += 2;
                    else if (d == '.' && pos + 1 < text.Length && IsIdentifierStart(text[pos + 1]))
                        pos++;
                    else if (text.AsSpan(start, pos - start).EndsWith("operator", StringComparison.Ordinal) && GetOperatorLength(text, pos) is int length and > 0)
                        pos += length;
                    else if (d == '(' && text.AsSpan(start, pos - start) is "__underlying_type" or "decltype" && FindClose(text, pos) is int close and > 0)
                        pos = close + 1;
                    else if (d == '<' && !(pos + 1 < text.Length && text[pos + 1] == '<') && FindTemplateEnd(text, pos) is int end and > 0)
                        pos = end + 1;
                    else
                        break;
                }
                // A conversion operator: "operator unsigned short".
                if (text.AsSpan(start, pos - start).EndsWith("operator", StringComparison.Ordinal) && pos + 1 < text.Length && text[pos] == ' ' && IsIdentifierStart(text[pos + 1]))
                {
                    int end = pos;
                    while (end < text.Length && text[end] is not ('(' or ')' or ';' or ',' or '\n'))
                        end++;
                    pos = end;
                    while (text[pos - 1] == ' ')
                        pos--;
                }
                tokens.Add(new Token(TokenKind.Identifier, text[start..pos], line, column));
                continue;
            }
            if (char.IsAsciiDigit(c))
            {
                int start = pos++;
                while (pos < text.Length && (char.IsAsciiLetterOrDigit(text[pos]) || text[pos] == '_'))
                    pos++;
                tokens.Add(new Token(TokenKind.Number, text[start..pos], line, column));
                continue;
            }
            if (c == '\'')
            {
                int end = text.IndexOf('\'', pos + 1);
                if (end < 0)
                    throw new DeclarationParseException("unterminated character constant", line, column);
                tokens.Add(new Token(TokenKind.Number, text[pos..(end + 1)], line, column));
                pos = end + 1;
                continue;
            }
            if (text.AsSpan(pos).StartsWith("...", StringComparison.Ordinal))
            {
                tokens.Add(new Token(TokenKind.Punct, "...", line, column));
                pos += 3;
                continue;
            }
            if (pos + 1 < text.Length && (text.AsSpan(pos, 2) is "<<" or ">>" or "::"))
            {
                tokens.Add(new Token(TokenKind.Punct, text.Substring(pos, 2), line, column));
                pos += 2;
                continue;
            }
            if ("{}()[];,*&:=+-|^~/%<>!?.".Contains(c, StringComparison.Ordinal))
            {
                tokens.Add(new Token(TokenKind.Punct, c.ToString(), line, column));
                pos++;
                continue;
            }
            throw new DeclarationParseException($"unexpected character '{c}'", line, column);
        }
        tokens.Add(new Token(TokenKind.End, "", line, pos - lineStart + 1));
        return tokens;
    }

    private static int FindClose(string text, int open)
    {
        int depth = 0;
        for (int i = open; i < text.Length; i++)
        {
            if (text[i] == '(')
                depth++;
            else if (text[i] == ')' && --depth == 0)
                return i;
        }
        return -1;
    }

    private static readonly string[] Operators =
    [
        "()", "[]", "->*", "->", "<<=", ">>=", "<<", ">>", "<=", ">=", "==", "!=", "&&", "||", "++", "--", "+=", "-=", "*=", "/=",
        "%=", "&=", "|=", "^=", "=", "<", ">", "+", "-", "*", "/", "%", "&", "|", "^", "~", "!", ",",
    ];

    // C++ operator names in member names: "operator=".
    private static int GetOperatorLength(string text, int pos)
    {
        foreach (string op in Operators)
        {
            if (text.AsSpan(pos).StartsWith(op, StringComparison.Ordinal))
                return op.Length;
        }
        return 0;
    }

    // A template argument list in a type name ("std::vector<int, std::allocator<int> >"): the index of its '>', or -1.
    private static int FindTemplateEnd(string text, int open)
    {
        int depth = 0;
        for (int i = open; i < text.Length; i++)
        {
            switch (text[i])
            {
                case '<':
                    depth++;
                    break;
                case '>':
                    if (--depth == 0)
                        return i;
                    break;
                case ';' or '{' or '}' or '\n':
                    return -1;
            }
        }
        return -1;
    }

    private static bool IsIdentifierStart(char c) => char.IsAsciiLetter(c) || c is '_' or '$' or '?' || c > 0x7F;

    private static bool IsIdentifierPart(char c) => IsIdentifierStart(c) || char.IsAsciiDigit(c) || c is '@';
}
