declare module 'mailauth/lib/dkim/sign.js' {
  export function dkimSign(
    input: string | Buffer,
    opts: { signatureData: { signingDomain: string; selector: string; privateKey: string }[] },
  ): Promise<{ signatures: string; errors: unknown[] }>;
}
