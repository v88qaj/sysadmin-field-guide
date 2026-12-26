# Small local servers that fail on purpose, and the certificates for them. Used only by the tests.
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;

public class FakeServer : IDisposable
{
    readonly TcpListener listener = new TcpListener(IPAddress.Loopback, 0);
    readonly List<TcpClient> clients = new List<TcpClient>();
    readonly string mode, reply;
    readonly X509Certificate2 certificate;
    public int Port;
    public string Requests = "";

    // mode: silent (accept and say nothing), close (drop after the first bytes), tls, http (send the reply),
    // proxy (send the reply to CONNECT, then behave as a TLS server), smtp (mail server that offers STARTTLS)
    public FakeServer(string mode, string reply, X509Certificate2 certificate)
    {
        this.mode = mode; this.reply = reply; this.certificate = certificate;
        listener.Start();
        Port = ((IPEndPoint)listener.LocalEndpoint).Port;
        Run(Accept);
    }
    static void Run(ThreadStart action) { var t = new Thread(action); t.IsBackground = true; t.Start(); }
    void Accept()
    {
        try { while (true) { var c = listener.AcceptTcpClient(); lock (clients) clients.Add(c); Run(delegate { Serve(c); }); } }
        catch (Exception) { }
    }
    void Serve(TcpClient client)
    {
        try
        {
            var stream = client.GetStream();
            if (mode == "silent") return;
            if (mode == "close") { stream.Read(new byte[16], 0, 16); client.LingerState = new LingerOption(true, 0); client.Close(); return; }
            if (mode == "http" || mode == "proxy")
            {
                var text = new StringBuilder();
                while (!text.ToString().EndsWith("\r\n\r\n")) { int b = stream.ReadByte(); if (b < 0) return; text.Append((char)b); }
                lock (clients) Requests += text.ToString();
                var bytes = Encoding.ASCII.GetBytes(reply);
                stream.Write(bytes, 0, bytes.Length);
                if (mode == "http") { client.Close(); return; }
            }
            if (mode == "smtp")
            {
                var reader = new StreamReader(stream, Encoding.ASCII);
                foreach (var answer in new[] { "220-fake\r\n220 ready\r\n", "250-fake\r\n250 STARTTLS\r\n", "220 go\r\n" })
                {
                    if (!answer.StartsWith("220-")) { if (reader.ReadLine() == null) return; }
                    var bytes = Encoding.ASCII.GetBytes(answer);
                    stream.Write(bytes, 0, bytes.Length);
                }
            }
            var ssl = new SslStream(stream);
            ssl.AuthenticateAsServer(certificate, false, SslProtocols.Tls12, false);
            ssl.Read(new byte[1], 0, 1);
        }
        catch (Exception) { }
    }
    public void Dispose() { listener.Stop(); lock (clients) foreach (var c in clients) c.Close(); }
}

public class FakeDns : IDisposable
{
    readonly UdpClient socket = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
    readonly string mode;
    public int Port;
    public int Queries;

    // mode: an IPv4 address to answer with, a response code as a number, or garbage
    public FakeDns(string mode)
    {
        this.mode = mode;
        Port = ((IPEndPoint)socket.Client.LocalEndPoint).Port;
        var t = new Thread(Serve); t.IsBackground = true; t.Start();
    }
    void Serve()
    {
        try
        {
            while (true)
            {
                var from = new IPEndPoint(IPAddress.Any, 0);
                var q = socket.Receive(ref from);
                Queries++;
                if (mode == "silent") continue;
                var a = new List<byte>(q);
                a[2] = 0x81; a[3] = 0x80;
                IPAddress ip; int code;
                if (mode == "garbage") { a[7] = 9; a.AddRange(new byte[] { 0x3F, 1, 2 }); }
                else if (int.TryParse(mode, out code)) a[3] = (byte)(0x80 | code);
                else if (IPAddress.TryParse(mode, out ip))
                {
                    // An alias first, as in real answers, then the address
                    a[7] = 2;
                    a.AddRange(new byte[] { 0xC0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xC0, 12 });
                    a.AddRange(new byte[] { 0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4 });
                    a.AddRange(ip.GetAddressBytes());
                }
                socket.Send(a.ToArray(), a.Count, from);
            }
        }
        catch (Exception) { }
    }
    public void Dispose() { socket.Close(); }
}
'@

# Create a certificate. Without -Issuer it is self-signed; with -Authority it can sign others.
function New-TestCertificate([string]$Name, $Issuer, [switch]$Authority, [int]$FromDays = -30, [int]$ToDays = 30) {
    $key = [Security.Cryptography.RSA]::Create(2048)
    $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new("CN=$Name", $key, 'SHA256', [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($Authority, $false, 0, $true))
    if (-not $Authority) {
        $names = [Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
        $address = $null
        if ([ipaddress]::TryParse($Name, [ref]$address)) { $names.AddIpAddress($address) } else { $names.AddDnsName($Name) }
        $request.CertificateExtensions.Add($names.Build())
    }
    if ($Authority) { $FromDays -= 30; $ToDays += 30 }                             # it must outlive what it signs
    $from = [DateTimeOffset]::UtcNow.AddDays($FromDays)
    $to = [DateTimeOffset]::UtcNow.AddDays($ToDays)
    if ($Issuer) {
        $public = $request.Create($Issuer, $from, $to, [guid]::NewGuid().ToByteArray())
        $certificate = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::CopyWithPrivateKey($public, $key)
    } else { $certificate = $request.CreateSelfSigned($from, $to) }
    # Windows needs the key in a store it can use for TLS
    [Security.Cryptography.X509Certificates.X509Certificate2]::new($certificate.Export('Pfx', 'test'), 'test', 'Exportable')
}
