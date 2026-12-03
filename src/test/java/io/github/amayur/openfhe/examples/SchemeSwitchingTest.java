package io.github.amayur.openfhe.examples;

import static io.github.amayur.openfhe.OpenFHE.*;
import static io.github.amayur.openfhe.examples.SimpleRealNumbersTest.assertClose;
import static org.junit.jupiter.api.Assertions.*;

import io.github.amayur.openfhe.*;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

// port of openfhe-python examples/pke/scheme-switching.py
public class SchemeSwitchingTest {
    static CryptoContext schemeSwitchContext(CCParamsCKKSRNS parameters, boolean advanced) {
        CryptoContext cc = GenCryptoContext(parameters);
        cc.Enable(PKE);
        cc.Enable(KEYSWITCH);
        cc.Enable(LEVELEDSHE);
        if (advanced) cc.Enable(ADVANCEDSHE);
        cc.Enable(SCHEMESWITCH);
        return cc;
    }

    static void printFHEW(BinFHEContext ccLWE, int logQ_ccLWE) {
        System.out.println("FHEW scheme is using lattice parameter " + ccLWE.Getn() + ",\n logQ " + logQ_ccLWE
                + ",\n and modulus q " + ccLWE.Getq() + "\n");
    }

    static double[] realValues(Plaintext p, int n) {
        return Arrays.copyOf(p.GetRealPackedValue(), n);
    }

    @Test
    public void switchCKKSToFHEW() {
        System.out.println("\n-----SwitchCKKSToFHEW-----\n");
        // Step 1: Setup CryptoContext for CKKS
        int multDepth = 3;
        int firstModSize = 60;
        int scaleModSize = 50;
        int ringDim = 4096;
        SecurityLevel sl = HEStd_NotSet;
        BINFHE_PARAMSET slBin = TOY;
        // The ciphertext modulus to be used for the ciphertext in FHEW, should be at most 32 bits
        int logQ_ccLWE = 25;
        int slots = 16; // sparsely-packed
        int batchSize = slots;

        CCParamsCKKSRNS parameters = new CCParamsCKKSRNS();
        parameters.SetMultiplicativeDepth(multDepth);
        parameters.SetFirstModSize(firstModSize);
        parameters.SetScalingModSize(scaleModSize);
        parameters.SetScalingTechnique(FIXEDMANUAL);
        parameters.SetSecurityLevel(sl);
        parameters.SetRingDim(ringDim);
        parameters.SetBatchSize(batchSize);
        CryptoContext cc = schemeSwitchContext(parameters, false);
        System.out.println("CKKS scheme is using ring dimension " + cc.GetRingDimension() + ",");
        System.out.println("number of slots " + slots + ", and supports a multiplicative depth of " + multDepth + "\n");

        // Generate encryption keys
        KeyPair keys = cc.KeyGen();

        // Step 2: Prepare the FHEW cryptocontext and keys for FHEW and scheme switching
        SchSwchParams params = new SchSwchParams();
        params.SetSecurityLevelCKKS(sl);
        params.SetSecurityLevelFHEW(slBin);
        params.SetCtxtModSizeFHEWLargePrec(logQ_ccLWE);
        params.SetNumSlotsCKKS(slots);
        LWEPrivateKey privateKeyFHEW = cc.EvalCKKStoFHEWSetup(params);
        BinFHEContext ccLWE = cc.GetBinCCForSchemeSwitch();
        cc.EvalCKKStoFHEWKeyGen(keys, privateKeyFHEW);
        printFHEW(ccLWE, logQ_ccLWE);

        // Step 3: Precompute the necessary values and keys for CKKS to FHEW switching
        long pLWE1 = ccLWE.GetMaxPlaintextSpace(); // Small precision
        long modulus_LWE = 1L << logQ_ccLWE;
        long beta = ccLWE.GetBeta();
        double pLWE2 = modulus_LWE / (2.0 * beta); // Large precision
        double scale1 = 1.0 / pLWE1;
        double scale2 = 1.0 / pLWE2;

        // Perform the precomputation for switching
        cc.EvalCKKStoFHEWPrecompute(scale1);

        // Step 4: Encoding and encryption of inputs
        // Inputs
        double[] x1 = {0.0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0};
        double[] x2 = {0.0, 271.1, 30000.0, pLWE2 - 2};
        int encodedLength1 = x1.length;
        int encodedLength2 = x2.length;

        // Encoding as plaintexts
        Plaintext ptxt1 = cc.MakeCKKSPackedPlaintext(x1, 1, 0);
        Plaintext ptxt2 = cc.MakeCKKSPackedPlaintext(x2, 1, 0);

        // Encrypt the encoded vectors
        Ciphertext c1 = cc.Encrypt(keys.publicKey(), ptxt1);
        Ciphertext c2 = cc.Encrypt(keys.publicKey(), ptxt2);

        // Step 5: Scheme switching from CKKS to FHEW
        // A: First scheme switching case
        // Transform the ciphertext from CKKS to FHEW
        List<LWECiphertext> cTemp = cc.EvalCKKStoFHEW(c1, encodedLength1);

        System.out.println("\n---Decrypting switched ciphertext with small precision (plaintext modulus " + pLWE1 + ") ---\n");
        long[] x1Int = new long[x1.length];
        for (int i = 0; i < x1.length; i++) x1Int[i] = Math.round(x1[i]) % pLWE1;
        ptxt1.SetLength(encodedLength1);
        System.out.println("Input x1: " + Arrays.toString(ptxt1.GetRealPackedValue()) + "; which rounds to " + Arrays.toString(x1Int));
        System.out.println("FHEW Decryption");
        assertEquals(encodedLength1, cTemp.size());
        for (int i = 0; i < cTemp.size(); i++) {
            long result = ccLWE.Decrypt(privateKeyFHEW, cTemp.get(i), pLWE1);
            System.out.print(result + " ");
            // x.5 can round either way depending on noise
            boolean boundary = Math.abs(x1[i] - Math.floor(x1[i]) - 0.5) < 1e-9;
            if (boundary) assertTrue(result == (long) Math.floor(x1[i]) || result == x1Int[i], "slot " + i);
            else assertEquals(x1Int[i], result, "slot " + i);
        }
        System.out.println("\n");

        // B: Second scheme switching case
        // Perform the precomputation for switching
        cc.EvalCKKStoFHEWPrecompute(scale2);
        // Transform the ciphertext from CKKS to FHEW (only for the number of inputs given)
        List<LWECiphertext> cTemp2 = cc.EvalCKKStoFHEW(c2, encodedLength2);

        System.out.println("\n---Decrypting switched ciphertext with large precision (plaintext modulus " + pLWE2 + ") ---\n");
        ptxt2.SetLength(encodedLength2);
        System.out.println("Input x2: " + Arrays.toString(ptxt2.GetRealPackedValue()));
        System.out.println("FHEW Decryption");
        long[] large = new long[cTemp2.size()];
        for (int i = 0; i < cTemp2.size(); i++) {
            large[i] = ccLWE.Decrypt(privateKeyFHEW, cTemp2.get(i), (long) pLWE2);
            System.out.print(large[i] + " ");
            assertEquals(Math.round(x2[i]) % (long) pLWE2, large[i], 1, "large-precision slot " + i);
        }
        System.out.println("\n");

        // C: Decompose the FHEW ciphertexts in smaller digits
        System.out.println("Decomposed values for digit size of " + pLWE1 + ":");
        // Generate the bootstrapping keys (refresh and switching keys)
        ccLWE.BTKeyGen(privateKeyFHEW);
        for (int j = 0; j < cTemp2.size(); j++) {
            // Decompose the large ciphertext into small ciphertexts that fit in q
            List<LWECiphertext> decomp = ccLWE.EvalDecomp(cTemp2.get(j));
            // Decryption
            long p = ccLWE.GetMaxPlaintextSpace();
            long recomposed = 0;
            long weight = 1;
            for (int i = 0; i < decomp.size(); i++) {
                LWECiphertext ct = decomp.get(i);
                if (i == decomp.size() - 1) {
                    // when the digit size does not evenly divide the plaintext modulus, the last digit
                    // is decrypted under a smaller plaintext modulus
                    p = (long) (pLWE2 / Math.pow(pLWE1, Math.floor(Math.log(pLWE2) / Math.log(pLWE1))));
                }
                long resultDecomp = ccLWE.Decrypt(privateKeyFHEW, ct, p);
                System.out.println("( " + resultDecomp + " * " + pLWE1 + " ^ " + i + " )");
                if (i != decomp.size() - 1) System.out.print("+ ");
                recomposed += resultDecomp * weight;
                weight *= pLWE1;
            }
            System.out.println("\n");
            assertEquals(large[j], Math.floorMod(recomposed, (long) pLWE2), "recomposed slot " + j);
        }
    }

    @Test
    public void switchFHEWtoCKKS() {
        System.out.println("\n-----SwitchFHEWtoCKKS-----\n");
        System.out.println("Output precision is only wrt the operations in CKKS after switching back.\n");

        // Step 1: Setup CryptoContext for CKKS to be switched into
        // A. Specify main parameters
        ScalingTechnique scTech = FIXEDAUTO;
        // for r = 3 in FHEWtoCKKS, Chebyshev max depth allowed is 9, 1 more level for postscaling
        int multDepth = 3 + 9 + 1;
        if (scTech == FLEXIBLEAUTOEXT) multDepth += 1;
        int scaleModSize = 50;
        int ringDim = 8192;
        SecurityLevel sl = HEStd_NotSet; // If this is not HEStd_NotSet, ensure ringDim is compatible
        int logQ_ccLWE = 28;
        int slots = 16; // sparsely-packed
        int batchSize = slots;

        CCParamsCKKSRNS parameters = new CCParamsCKKSRNS();
        parameters.SetMultiplicativeDepth(multDepth);
        parameters.SetScalingModSize(scaleModSize);
        parameters.SetScalingTechnique(scTech);
        parameters.SetSecurityLevel(sl);
        parameters.SetRingDim(ringDim);
        parameters.SetBatchSize(batchSize);
        CryptoContext cc = schemeSwitchContext(parameters, true);
        System.out.println("CKKS scheme is using ring dimension " + cc.GetRingDimension() + ",\n number of slots " + slots
                + ", and suports a multiplicative depth of " + multDepth + "\n");

        // Generate encryption keys
        KeyPair keys = cc.KeyGen();

        // Step 2: Prepare the FHEW cryptocontext and keys for FHEW and scheme switching
        BinFHEContext ccLWE = new BinFHEContext();
        ccLWE.GenerateBinFHEContext(TOY, false, logQ_ccLWE, 0, GINX, false);
        // LWE private key
        LWEPrivateKey lwesk = ccLWE.KeyGen();
        printFHEW(ccLWE, logQ_ccLWE);

        // Step 3. Precompute the necessary keys and information for switching from FHEW to CKKS
        cc.EvalFHEWtoCKKSSetup(ccLWE, slots, logQ_ccLWE);
        cc.EvalFHEWtoCKKSKeyGen(keys, lwesk);

        // Step 4: Encrypt inputs
        long pLWE1 = ccLWE.GetMaxPlaintextSpace(); // Small precision
        int pLWE2 = 256; // Medium precision
        long modulus_LWE = 1L << logQ_ccLWE;
        long beta = ccLWE.GetBeta();
        int pLWE3 = (int) (modulus_LWE / (2 * beta)); // Large precision
        long[] x1 = {1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 0, 0};
        long[] x2 = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
        // pad with zeros when fewer inputs than slots are given
        x1 = Arrays.copyOf(x1, Math.max(x1.length, slots));
        x2 = Arrays.copyOf(x2, Math.max(x2.length, slots));

        // Encrypt
        // Encrypted under small plaintext modulus p = 4 and ciphertext modulus
        List<LWECiphertext> ctxtsLWE1 = new ArrayList<>();
        for (int i = 0; i < slots; i++) ctxtsLWE1.add(ccLWE.Encrypt(lwesk, x1[i]));
        // Encrypted under larger plaintext modulus p = 16 but small ciphertext modulus
        List<LWECiphertext> ctxtsLWE2 = new ArrayList<>();
        for (int i = 0; i < slots; i++) ctxtsLWE2.add(ccLWE.Encrypt(lwesk, x1[i], FRESH, pLWE1));
        // Encrypted under larger plaintext modulus and large ciphertext modulus
        List<LWECiphertext> ctxtsLWE3 = new ArrayList<>();
        for (int i = 0; i < slots; i++) ctxtsLWE3.add(ccLWE.Encrypt(lwesk, x2[i], FRESH, pLWE2, modulus_LWE));
        // Encrypted under large plaintext modulus and large ciphertext modulus
        List<LWECiphertext> ctxtsLWE4 = new ArrayList<>();
        for (int i = 0; i < slots; i++) ctxtsLWE4.add(ccLWE.Encrypt(lwesk, x2[i], FRESH, pLWE3, modulus_LWE));

        double[] x1d = Arrays.stream(x1).asDoubleStream().toArray();
        double[] x2d = Arrays.stream(x2).asDoubleStream().toArray();

        // Step 5. Perform the scheme switching
        Ciphertext cTemp = cc.EvalFHEWtoCKKS(ctxtsLWE1, slots, slots);
        System.out.println("\n---Input x1: " + Arrays.toString(x1) + " encrypted under p = 4 and Q = " + ctxtsLWE1.get(0).GetModulus() + " ---");
        // Step 6. Decrypt
        Plaintext plaintextDec = cc.Decrypt(keys.secretKey(), cTemp);
        plaintextDec.SetLength(slots);
        System.out.println("Switched CKKS decryption 1: " + plaintextDec);
        // the FHEW noise of the TOY parameters carries over into the switched values
        assertClose(x1d, plaintextDec.GetRealPackedValue(), 0.1);

        // Step 5'. Perform the scheme switching
        cTemp = cc.EvalFHEWtoCKKS(ctxtsLWE2, slots, slots, (int) pLWE1, 0, pLWE1);
        System.out.println("\n---Input x1: " + Arrays.toString(x1) + " encrypted under p = " + pLWE1 + " and Q = " + ctxtsLWE2.get(0).GetModulus() + " ---");
        plaintextDec = cc.Decrypt(keys.secretKey(), cTemp);
        plaintextDec.SetLength(slots);
        System.out.println("Switched CKKS decryption 2: " + plaintextDec);
        assertClose(x1d, plaintextDec.GetRealPackedValue(), 0.1);

        cTemp = cc.EvalFHEWtoCKKS(ctxtsLWE3, slots, slots, pLWE2, 0, pLWE2);
        System.out.println("\n---Input x2: " + Arrays.toString(x2) + " encrypted under p = " + pLWE2 + " and Q = " + ctxtsLWE3.get(0).GetModulus() + " ---");
        plaintextDec = cc.Decrypt(keys.secretKey(), cTemp);
        plaintextDec.SetLength(slots);
        System.out.println("Switched CKKS decryption 3: " + plaintextDec);
        assertClose(x2d, plaintextDec.GetRealPackedValue(), 0.5);

        Ciphertext cTemp2 = cc.EvalFHEWtoCKKS(ctxtsLWE4, slots, slots, pLWE3, 0, pLWE3);
        System.out.println("\n---Input x2: " + Arrays.toString(x2) + " encrypted under p = " + pLWE3 + " and Q = " + ctxtsLWE4.get(0).GetModulus() + " ---");
        plaintextDec = cc.Decrypt(keys.secretKey(), cTemp2);
        plaintextDec.SetLength(slots);
        System.out.println("Switched CKKS decryption 4: " + plaintextDec);
        assertClose(x2d, plaintextDec.GetRealPackedValue(), 0.5);
    }

    @Test
    public void floorViaSchemeSwitching() {
        System.out.println("\n-----FloorViaSchemeSwitching-----\n");
        System.out.println("Output precision is only wrt the operations in CKKS after switching back.\n");

        // Step 1: Setup CryptoContext for CKKS
        ScalingTechnique scTech = FIXEDAUTO;
        // for r = 3 in FHEWtoCKKS, Chebyshev max depth allowed is 9, 1 more level for postscaling
        int multDepth = 3 + 9 + 1;
        if (scTech == FLEXIBLEAUTOEXT) multDepth += 1;
        int scaleModSize = 50;
        int ringDim = 8192;
        SecurityLevel sl = HEStd_NotSet;
        BINFHE_PARAMSET slBin = TOY;
        int logQ_ccLWE = 23;
        int slots = 16; // sparsely-packed
        int batchSize = slots;

        CCParamsCKKSRNS parameters = new CCParamsCKKSRNS();
        parameters.SetMultiplicativeDepth(multDepth);
        parameters.SetScalingModSize(scaleModSize);
        parameters.SetScalingTechnique(scTech);
        parameters.SetSecurityLevel(sl);
        parameters.SetRingDim(ringDim);
        parameters.SetBatchSize(batchSize);
        CryptoContext cc = schemeSwitchContext(parameters, true);
        System.out.println("CKKS scheme is using ring dimension " + cc.GetRingDimension() + ",\n number of slots " + slots
                + ", and suports a multiplicative depth of " + multDepth + "\n");

        // Generate encryption keys
        KeyPair keys = cc.KeyGen();

        // Step 2: Prepare the FHEW cryptocontext and keys for FHEW and scheme switching
        SchSwchParams params = new SchSwchParams();
        params.SetSecurityLevelCKKS(sl);
        params.SetSecurityLevelFHEW(slBin);
        params.SetCtxtModSizeFHEWLargePrec(logQ_ccLWE);
        params.SetNumSlotsCKKS(slots);
        params.SetNumValues(slots);
        LWEPrivateKey privateKeyFHEW = cc.EvalSchemeSwitchingSetup(params);
        BinFHEContext ccLWE = cc.GetBinCCForSchemeSwitch();
        cc.EvalSchemeSwitchingKeyGen(keys, privateKeyFHEW);
        // Generate bootstrapping key for EvalFloor
        ccLWE.BTKeyGen(privateKeyFHEW);
        printFHEW(ccLWE, logQ_ccLWE);

        // Step 3: Precompute the necessary values and keys for CKKS to FHEW switching
        long modulus_CKKS_from = cc.GetModulusCKKS();
        System.out.println("CKKS modulus before switching: " + modulus_CKKS_from);
        long modulus_LWE = 1L << logQ_ccLWE;
        long beta = ccLWE.GetBeta();
        int pLWE = (int) (modulus_LWE / (2 * beta)); // Large precision
        double scaleCF = 1.0 / pLWE;
        cc.EvalCKKStoFHEWPrecompute(scaleCF);

        // Step 4: Encoding and encryption of inputs
        double[] x1 = {0.0, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0, 11.0, 12.0, 13.0, 14.0, 15.0};
        Plaintext ptxt1 = cc.MakeCKKSPackedPlaintext(x1, 1, 0, null);
        Ciphertext c1 = cc.Encrypt(keys.publicKey(), ptxt1);

        // Step 5: Scheme switching from CKKS to FHEW
        List<LWECiphertext> cTemp = cc.EvalCKKStoFHEW(c1, slots);

        // Step 6: Evaluate the floor function
        int bits = 2;
        List<LWECiphertext> cFloor = new ArrayList<>();
        for (LWECiphertext ct : cTemp) cFloor.add(ccLWE.EvalFloor(ct, bits));

        System.out.println("Input x1: " + Arrays.toString(realValues(ptxt1, slots)));
        System.out.print("Expected result for EvalFloor with " + bits + " bits: ");
        double[] expected = new double[slots];
        for (int i = 0; i < slots; i++) {
            expected[i] = (int) x1[i] >> bits;
            System.out.print(((int) x1[i] >> bits) + " ");
        }
        System.out.print("\nFHEW decryption p = " + pLWE + "/(1 << bits) = " + pLWE / (1 << bits) + ": ");
        for (int i = 0; i < cFloor.size(); i++) {
            long pFloor = ccLWE.Decrypt(privateKeyFHEW, cFloor.get(i), pLWE / (1 << bits));
            System.out.print(pFloor + " ");
            assertEquals((long) expected[i], pFloor, "FHEW floor slot " + i);
        }
        System.out.println("\n");

        // Step 7: Scheme switching from FHEW to CKKS
        Ciphertext cTemp2 = cc.EvalFHEWtoCKKS(cFloor, slots, slots, pLWE / (1 << bits), 0, pLWE / (double) (1 << bits));
        Plaintext plaintextDec2 = cc.Decrypt(keys.secretKey(), cTemp2);
        plaintextDec2.SetLength(slots);
        System.out.println("Switched floor decryption modulus_LWE mod " + pLWE / (1 << bits) + ": " + plaintextDec2);
        assertClose(expected, plaintextDec2.GetRealPackedValue(), 1e-1);
    }

    // f(x) = x^3 + 2x^2 + 1 mod p
    static long fp(long m, long p1) {
        if (m < p1) return (m * m * m + 2 * m * m + 1) % p1;
        long h = m - p1 / 2;
        return (h * h * h + 2 * h * h + 1) % p1;
    }

    @Test
    public void funcViaSchemeSwitching() {
        System.out.println("\n-----FuncViaSchemeSwitching-----\n");
        System.out.println("Output precision is only wrt the operations in CKKS after switching back.\n");

        // Step 1: Setup CryptoContext for CKKS
        int multDepth = 9 + 3 + 2; // 1 for CKKS to FHEW, 14 for FHEW to CKKS
        int scaleModSize = 50;
        int ringDim = 2048;
        SecurityLevel sl = HEStd_NotSet;
        BINFHE_PARAMSET slBin = TOY;
        int logQ_ccLWE = 25;
        boolean arbFunc = true;
        int slots = 8; // sparsely-packed
        int batchSize = slots;

        CCParamsCKKSRNS parameters = new CCParamsCKKSRNS();
        parameters.SetMultiplicativeDepth(multDepth);
        parameters.SetScalingModSize(scaleModSize);
        parameters.SetScalingTechnique(FIXEDMANUAL);
        parameters.SetSecurityLevel(sl);
        parameters.SetRingDim(ringDim);
        parameters.SetBatchSize(batchSize);
        CryptoContext cc = schemeSwitchContext(parameters, true);
        System.out.println("CKKS scheme is using ring dimension " + cc.GetRingDimension() + ",\n and number of slots " + slots + "\n");

        // Generate encryption keys
        KeyPair keys = cc.KeyGen();

        // Step 2: Prepare the FHEW cryptocontext and keys for FHEW and scheme switching
        SchSwchParams params = new SchSwchParams();
        params.SetSecurityLevelCKKS(sl);
        params.SetSecurityLevelFHEW(slBin);
        params.SetArbitraryFunctionEvaluation(arbFunc);
        params.SetCtxtModSizeFHEWLargePrec(logQ_ccLWE);
        params.SetNumSlotsCKKS(slots);
        params.SetNumValues(slots);
        LWEPrivateKey privateKeyFHEW = cc.EvalSchemeSwitchingSetup(params);
        BinFHEContext ccLWE = cc.GetBinCCForSchemeSwitch();
        cc.EvalSchemeSwitchingKeyGen(keys, privateKeyFHEW);
        // Generate the bootstrapping keys for EvalFunc in FHEW
        ccLWE.BTKeyGen(privateKeyFHEW);
        printFHEW(ccLWE, logQ_ccLWE);

        // Step 3: Precompute the necessary values and keys for CKKS to FHEW switching
        long pLWE = ccLWE.GetMaxPlaintextSpace(); // Small precision because GenerateLUTviaFunction needs p < q
        double scaleCF = 1.0 / pLWE;
        cc.EvalCKKStoFHEWPrecompute(scaleCF);

        // Step 3': Initialize the function f(x) = x^3 + 2x^2 + 1 % p and generate its LUT
        long[] lut = ccLWE.GenerateLUTviaFunction(SchemeSwitchingTest::fp, pLWE);

        // Step 4: Encoding and encryption of inputs
        double[] x1 = {0.0, 0.3, 2.0, 4.0, 5.0, 6.0, 7.0, 8.0};
        Plaintext ptxt1 = cc.MakeCKKSPackedPlaintext(x1, 1, 0, null);
        Ciphertext c1 = cc.Encrypt(keys.publicKey(), ptxt1);

        // Step 5: Scheme switching from CKKS to FHEW
        List<LWECiphertext> cTemp = cc.EvalCKKStoFHEW(c1, slots);
        System.out.println("Input x1: " + Arrays.toString(realValues(ptxt1, slots)));
        System.out.print("FHEW decryption: ");
        for (int i = 0; i < cTemp.size(); i++) {
            long result = ccLWE.Decrypt(privateKeyFHEW, cTemp.get(i), pLWE);
            System.out.print(result + " ");
            assertEquals(Math.round(x1[i]) % pLWE, result, "FHEW input slot " + i);
        }

        // Step 6: Evaluate the function
        List<LWECiphertext> cFunc = new ArrayList<>();
        for (LWECiphertext ct : cTemp) cFunc.add(ccLWE.EvalFunc(ct, lut));

        System.out.print("\nExpected result x^3 + 2*x + 1 mod p: ");
        for (int i = 0; i < slots; i++) System.out.print(fp((long) x1[i] % pLWE, pLWE) + " ");
        System.out.print("\nFHEW decryption mod " + pLWE + ": ");
        for (int i = 0; i < cFunc.size(); i++) {
            long pFunc = ccLWE.Decrypt(privateKeyFHEW, cFunc.get(i), pLWE);
            System.out.print(pFunc + " ");
            assertEquals(fp((long) x1[i] % pLWE, pLWE), pFunc, "FHEW func slot " + i);
        }
        System.out.println("\n");

        // Step 7: Scheme switching from FHEW to CKKS
        Ciphertext cTemp2 = cc.EvalFHEWtoCKKS(cFunc, slots, slots, (int) pLWE, 0, pLWE);
        Plaintext plaintextDec2 = cc.Decrypt(keys.secretKey(), cTemp2);
        plaintextDec2.SetLength(slots);
        System.out.println("\nSwitched decryption modulus_LWE mod " + pLWE + "\nworks only for messages << p: " + plaintextDec2);

        // Transform through arcsine
        cTemp2 = cc.EvalFHEWtoCKKS(cFunc, slots, slots, 4, 0, 2);
        plaintextDec2 = cc.Decrypt(keys.secretKey(), cTemp2);
        plaintextDec2.SetLength(slots);
        System.out.print("Arcsin(switched result) * p/2pi gives the correct result if messages are < p/4: ");
        for (int i = 0; i < slots; i++) {
            double x = Math.max(Math.min(plaintextDec2.GetRealPackedValue()[i], 1.0), -1.0);
            System.out.print(Math.asin(x) * pLWE / (2 * Math.PI) + " ");
        }
        System.out.println();
    }

    static int reduceRotation(int index, int slots) {
        if ((slots & (slots - 1)) == 0) {
            int n = Integer.numberOfTrailingZeros(slots);
            if (index >= 0) return index - ((index >> n) << n);
            return index + slots + ((Math.abs(index) >> n) << n);
        }
        return (slots + index % slots) % slots;
    }

    static long[] rotateInt(long[] a, int index) {
        int slots = a.length;
        long[] result = new long[slots];
        if (index < 0 || index > slots) index = reduceRotation(index, slots);
        if (index == 0) return a.clone();
        for (int i = 0; i < slots - index; i++) result[i] = a[i + index];
        for (int i = slots - index; i < slots; i++) result[i] = a[i + index - slots];
        return result;
    }

    @Test
    public void polyViaSchemeSwitching() {
        System.out.println("\n-----PolyViaSchemeSwitching-----\n");

        // Step 1: Setup CryptoContext for CKKS to be switched into
        ScalingTechnique scTech = FIXEDAUTO;
        // for r = 3 in FHEWtoCKKS, Chebyshev max depth allowed is 9, 1 more level for postscaling,
        // 3 levels for functionality
        int multDepth = 3 + 9 + 1 + 2;
        if (scTech == FLEXIBLEAUTOEXT) multDepth += 1;
        int scaleModSize = 50;
        int ringDim = 2048;
        SecurityLevel sl = HEStd_NotSet;
        BINFHE_PARAMSET slBin = TOY;
        int logQ_ccLWE = 25;
        int slots = 16; // sparsely-packed
        int batchSize = slots;

        CCParamsCKKSRNS parameters = new CCParamsCKKSRNS();
        parameters.SetMultiplicativeDepth(multDepth);
        parameters.SetScalingModSize(scaleModSize);
        parameters.SetScalingTechnique(scTech);
        parameters.SetSecurityLevel(sl);
        parameters.SetRingDim(ringDim);
        parameters.SetBatchSize(batchSize);
        CryptoContext cc = schemeSwitchContext(parameters, true);
        System.out.println("CKKS scheme is using ring dimension " + cc.GetRingDimension() + ",\n number of slots " + slots
                + ", and suports a multiplicative depth of " + multDepth + "\n");

        // Generate encryption keys
        KeyPair keys = cc.KeyGen();

        // Step 2: Prepare the FHEW cryptocontext and keys for FHEW and scheme switching
        SchSwchParams params = new SchSwchParams();
        params.SetSecurityLevelCKKS(sl);
        params.SetSecurityLevelFHEW(slBin);
        params.SetCtxtModSizeFHEWLargePrec(logQ_ccLWE);
        params.SetNumSlotsCKKS(slots);
        params.SetNumValues(slots);
        LWEPrivateKey privateKeyFHEW = cc.EvalSchemeSwitchingSetup(params);
        BinFHEContext ccLWE = cc.GetBinCCForSchemeSwitch();
        cc.EvalSchemeSwitchingKeyGen(keys, privateKeyFHEW);
        printFHEW(ccLWE, logQ_ccLWE);

        // Step 3: Precompute the necessary values and keys for CKKS to FHEW switching
        long pLWE1 = ccLWE.GetMaxPlaintextSpace(); // Small precision
        long modulus_LWE = 1L << logQ_ccLWE;
        long beta = ccLWE.GetBeta();
        int pLWE2 = (int) (modulus_LWE / (2 * beta)); // Large precision
        double scale1 = 1.0 / pLWE1;
        double scale2 = 1.0 / pLWE2;

        // Generate keys for the CKKS intermediate computation
        cc.EvalMultKeyGen(keys.secretKey());
        cc.EvalRotateKeyGen(keys.secretKey(), new int[] {1, 2});

        // Step 4: Encoding and encryption of inputs
        long[] x1 = {1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 0, 0};
        long[] x2 = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};

        // Compute the expected results of the computation in CKKS
        long[] x1Rot = rotateInt(x1, 1);
        for (int i = 0; i < x1.length; i++) x1Rot[i] += x1[i];
        long[] x1Int = new long[x1.length];
        for (int i = 0; i < x1.length; i++) x1Int[i] = Math.round(0.25 * x1Rot[i] * x1Rot[i]) % pLWE1;
        long[] x2Rot = rotateInt(x2, 2);
        for (int i = 0; i < x2.length; i++) x2Rot[i] += x2[i];
        long[] x2Int = new long[x2.length];
        for (int i = 0; i < x2.length; i++) x2Int[i] = Math.round(0.25 * x2Rot[i] * x2Rot[i]) % pLWE2;

        // Encrypt
        List<LWECiphertext> ctxtsLWE1 = new ArrayList<>();
        for (int i = 0; i < slots; i++) ctxtsLWE1.add(ccLWE.Encrypt(privateKeyFHEW, x1[i]));
        List<LWECiphertext> ctxtsLWE2 = new ArrayList<>();
        for (int i = 0; i < slots; i++) ctxtsLWE2.add(ccLWE.Encrypt(privateKeyFHEW, x2[i], FRESH, pLWE2, modulus_LWE));

        // Step 5. Perform the scheme switching
        Ciphertext cTemp = cc.EvalFHEWtoCKKS(ctxtsLWE1, slots, slots);
        System.out.println("\n---Input x1: " + Arrays.toString(x1) + " encrypted under p = 4 and Q = " + ctxtsLWE1.get(0).GetModulus() + " ---\n");

        // Step 6. Perform the desired computation in CKKS
        Ciphertext cPoly = cc.EvalAdd(cTemp, cc.EvalRotate(cTemp, 1));
        cPoly = cc.EvalMult(cc.EvalMult(cPoly, cPoly), 0.25);

        // Perform the precomputation for switching back to CKKS
        cc.EvalCKKStoFHEWPrecompute(scale1);
        // Tranform the ciphertext from CKKS to FHEW
        List<LWECiphertext> cTemp1 = cc.EvalCKKStoFHEW(cPoly, slots);

        System.out.println("round( 0.5 * (x1 + rot(x1,1) )^2 ): " + Arrays.toString(x1Int) + "\n");
        System.out.print("\nFHEW decryption with plaintext modulus " + pLWE1 + ": ");
        for (int i = 0; i < cTemp1.size(); i++) {
            long result = ccLWE.Decrypt(privateKeyFHEW, cTemp1.get(i), pLWE1);
            System.out.print(result + " ");
            assertEquals(x1Int[i], result, "x1 slot " + i);
        }
        System.out.println("\n");

        // Step 5'. Perform the scheme switching
        cTemp = cc.EvalFHEWtoCKKS(ctxtsLWE2, slots, slots, pLWE2, 0, pLWE2);
        System.out.println("\n---Input x2: " + Arrays.toString(x2) + " encrypted under p = " + pLWE2 + " and Q = " + ctxtsLWE2.get(0).GetModulus() + " ---\n");

        // Step 6'. Perform the desired computation in CKKS
        cPoly = cc.EvalAdd(cTemp, cc.EvalRotate(cTemp, 2));
        cPoly = cc.EvalMult(cc.EvalMult(cPoly, cPoly), 0.25);

        // Perform the precomputation for switching back to CKKS
        cc.EvalCKKStoFHEWPrecompute(scale2);
        // Tranform the ciphertext from CKKS to FHEW
        List<LWECiphertext> cTemp2 = cc.EvalCKKStoFHEW(cPoly, slots);

        System.out.println("round( 0.5 * (x2 + rot(x2,2) )^2 ): " + Arrays.toString(x2Int) + "\n");
        System.out.print("\nFHEW decryption with plaintext modulus " + pLWE2 + ": ");
        for (int i = 0; i < cTemp2.size(); i++) {
            long result = ccLWE.Decrypt(privateKeyFHEW, cTemp2.get(i), pLWE2);
            System.out.print(result + " ");
            assertEquals(x2Int[i], result, 1, "x2 slot " + i);
        }
        System.out.println("\n");
    }

    @Test
    public void comparisonViaSchemeSwitching() {
        System.out.println("\n-----ComparisonViaSchemeSwitching-----\n");
        System.out.println("Output precision is only wrt the operations in CKKS after switching back.\n");

        // Step 1: Setup CryptoContext for CKKS
        ScalingTechnique scTech = FIXEDAUTO;
        int multDepth = 17;
        if (scTech == FLEXIBLEAUTOEXT) multDepth += 1;
        int scaleModSize = 50;
        int firstModSize = 60;
        int ringDim = 8192;
        SecurityLevel sl = HEStd_NotSet;
        BINFHE_PARAMSET slBin = TOY;
        int logQ_ccLWE = 25;
        int slots = 16; // sparsely-packed
        int batchSize = slots;

        CCParamsCKKSRNS parameters = new CCParamsCKKSRNS();
        parameters.SetMultiplicativeDepth(multDepth);
        parameters.SetScalingModSize(scaleModSize);
        parameters.SetFirstModSize(firstModSize);
        parameters.SetScalingTechnique(scTech);
        parameters.SetSecurityLevel(sl);
        parameters.SetRingDim(ringDim);
        parameters.SetBatchSize(batchSize);
        parameters.SetSecretKeyDist(UNIFORM_TERNARY);
        parameters.SetKeySwitchTechnique(HYBRID);
        parameters.SetNumLargeDigits(3);
        CryptoContext cc = schemeSwitchContext(parameters, true);
        System.out.println("CKKS scheme is using ring dimension " + cc.GetRingDimension() + ",\n and number of slots " + slots
                + "\n and supports a multiplicative depth of " + multDepth + "\n");

        // Generate encryption keys
        KeyPair keys = cc.KeyGen();

        // Step 2: Prepare the FHEW cryptocontext and keys for FHEW and scheme switching
        SchSwchParams params = new SchSwchParams();
        params.SetSecurityLevelCKKS(sl);
        params.SetSecurityLevelFHEW(slBin);
        params.SetCtxtModSizeFHEWLargePrec(logQ_ccLWE);
        params.SetNumSlotsCKKS(slots);
        params.SetNumValues(slots);
        LWEPrivateKey privateKeyFHEW = cc.EvalSchemeSwitchingSetup(params);
        BinFHEContext ccLWE = cc.GetBinCCForSchemeSwitch();
        cc.EvalSchemeSwitchingKeyGen(keys, privateKeyFHEW);
        printFHEW(ccLWE, logQ_ccLWE);

        // Step 3: Precompute the necessary values and keys for CKKS to FHEW switching
        long pLWE1 = ccLWE.GetMaxPlaintextSpace(); // Small precision
        System.out.println("Small plaintext modulus: " + pLWE1);
        long modulus_LWE = 1L << logQ_ccLWE;
        long beta = ccLWE.GetBeta();
        int pLWE2 = (int) (modulus_LWE / (2 * beta)); // Large precision
        double scaleSignFHEW = 1.0;
        cc.EvalCompareSwitchPrecompute(pLWE2, scaleSignFHEW);

        // Step 4: Encoding and encryption of inputs
        double[] x1 = {0.0, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0, 11.0, 12.0, 13.0, 14.0, 15.0};
        double[] x2 = new double[slots];
        Arrays.fill(x2, 5.25);
        Plaintext ptxt1 = cc.MakeCKKSPackedPlaintext(x1, 1, 0, null, slots);
        Plaintext ptxt2 = cc.MakeCKKSPackedPlaintext(x2, 1, 0, null, slots);
        Ciphertext c1 = cc.Encrypt(keys.publicKey(), ptxt1);
        Ciphertext c2 = cc.Encrypt(keys.publicKey(), ptxt2);

        // Compute the difference to compare to zero
        Ciphertext cDiff = cc.EvalSub(c1, c2);

        // Step 5: Scheme switching from CKKS to FHEW
        Plaintext pDiff = cc.Decrypt(keys.secretKey(), cDiff);
        pDiff.SetLength(slots);
        double[] diff = pDiff.GetRealPackedValue();
        System.out.print("Difference of inputs: ");
        for (int i = 0; i < slots; i++) System.out.print(diff[i] + " ");
        double eps = 0.0001;
        System.out.print("\nExpected sign result from CKKS: ");
        for (int i = 0; i < slots; i++) System.out.print((Math.round(diff[i] / eps) * eps < 0 ? 1 : 0) + " ");
        System.out.println();

        // Transform the ciphertext from CKKS to FHEW
        List<LWECiphertext> LWECiphertexts = cc.EvalCKKStoFHEW(cDiff, slots);
        System.out.print("\nFHEW decryption with plaintext modulus " + pLWE2 + ": ");
        for (LWECiphertext ct : LWECiphertexts) System.out.print(ccLWE.Decrypt(privateKeyFHEW, ct, pLWE2) + " ");
        System.out.print("\nExpected sign result in FHEW with plaintext modulus " + pLWE2 + " and scale " + scaleSignFHEW + ": ");
        for (int i = 0; i < slots; i++)
            System.out.print((Math.floorMod(Math.round(diff[i] * scaleSignFHEW), (long) pLWE2) - pLWE2 / 2.0 >= 0) + " ");
        System.out.println();

        // Step 6: Compute the sign
        System.out.print("Obtained sign result in FHEW with plaintext modulus " + pLWE2 + " and scale " + scaleSignFHEW + ": ");
        long[] signs = new long[LWECiphertexts.size()];
        for (int i = 0; i < LWECiphertexts.size(); i++) {
            signs[i] = ccLWE.Decrypt(privateKeyFHEW, ccLWE.EvalSign(LWECiphertexts.get(i)), 2);
            System.out.print(signs[i] + " ");
        }
        System.out.println();

        // Step 7: Scheme switching from FHEW to CKKS
        Ciphertext cResult = cc.EvalCompareSchemeSwitching(c1, c2, slots, slots);
        Plaintext plaintextDec3 = cc.Decrypt(keys.secretKey(), cResult);
        plaintextDec3.SetLength(slots);
        System.out.println("Decrypted switched result: " + plaintextDec3 + "\n");

        double[] cmp = plaintextDec3.GetRealPackedValue();
        for (int i = 0; i < slots; i++) {
            // the diff is rounded first: 5 - 5.25 -> 0, not negative
            int expected = Math.round(x1[i] - x2[i]) < 0 ? 1 : 0;
            assertEquals(expected, signs[i], "FHEW sign slot " + i);
            assertEquals(expected, cmp[i], 0.01, "CKKS comparison slot " + i);
        }
    }

    // shared part of the four argmin examples
    static void argmin(String name, ScalingTechnique scTech, int slots, boolean alt, boolean unit) {
        System.out.println("\n-----" + name + "-----\n");
        System.out.println("Output precision is only wrt the operations in CKKS after switching back\n");

        // Step 1: Setup CryptoContext for CKKS
        int scaleModSize = 50;
        int firstModSize = 60;
        int ringDim = 8192;
        SecurityLevel sl = HEStd_NotSet;
        BINFHE_PARAMSET slBin = TOY;
        int logQ_ccLWE = 25;
        boolean oneHot = true; // Change to false if the output should not be one-hot encoded
        int batchSize = slots;
        int numValues = slots;
        // 13 for FHEW to CKKS, log2(numValues) for argmin
        int multDepth = 9 + 3 + 1 + Integer.numberOfTrailingZeros(numValues);
        if (scTech == FLEXIBLEAUTOEXT) multDepth += 1;

        CCParamsCKKSRNS parameters = new CCParamsCKKSRNS();
        parameters.SetMultiplicativeDepth(multDepth);
        parameters.SetScalingModSize(scaleModSize);
        parameters.SetFirstModSize(firstModSize);
        if (scTech != null) parameters.SetScalingTechnique(scTech);
        parameters.SetSecurityLevel(sl);
        parameters.SetRingDim(ringDim);
        parameters.SetBatchSize(batchSize);
        CryptoContext cc = schemeSwitchContext(parameters, true);
        if (unit) cc.Enable(FHE);
        System.out.println("CKKS scheme is using ring dimension " + cc.GetRingDimension() + ",");
        System.out.println("number of slots " + slots + ", and supports a multiplicative depth of " + multDepth + "\n");

        // Generate encryption keys
        KeyPair keys = cc.KeyGen();

        // Step 2: Prepare the FHEW cryptocontext and keys for FHEW and scheme switching
        SchSwchParams params = new SchSwchParams();
        params.SetSecurityLevelCKKS(sl);
        params.SetSecurityLevelFHEW(slBin);
        params.SetCtxtModSizeFHEWLargePrec(logQ_ccLWE);
        params.SetNumSlotsCKKS(slots);
        params.SetNumValues(numValues);
        params.SetComputeArgmin(true);
        // alternative mode of argmin which has fewer rotation keys and does more operations in FHEW than in CKKS
        if (alt) params.SetUseAltArgmin(true);
        LWEPrivateKey privateKeyFHEW = cc.EvalSchemeSwitchingSetup(params);
        BinFHEContext ccLWE = cc.GetBinCCForSchemeSwitch();
        cc.EvalSchemeSwitchingKeyGen(keys, privateKeyFHEW);
        printFHEW(ccLWE, logQ_ccLWE);

        // Step 3: Precompute the necessary values and keys for CKKS to FHEW switching
        double[] x1 = {-1.125, -1.12, 5.0, 6.0, -1.0, 2.0, 8.0, -1.0, 9.0, 10.0, 11.0, 12.0, 13.0, 14.0, 15.25, 15.30};
        double scale = 1;
        if (unit) {
            // inputs are scaled into the unit circle, so no extra precomputation scaling is needed
            cc.EvalCompareSwitchPrecompute(1, 1);
            x1 = Arrays.copyOf(x1, Math.max(x1.length, slots));
            System.out.println("Input: " + Arrays.toString(x1));
            long p = 1L << (firstModSize - scaleModSize - 1);
            scale = 2.0 * p;
            for (int i = 0; i < x1.length; i++) x1[i] /= scale;
            System.out.println("Input scaled: " + Arrays.toString(x1));
        } else {
            double scaleSign = 512;
            long modulus_LWE = 1L << logQ_ccLWE;
            long beta = ccLWE.GetBeta();
            int pLWE = (int) (modulus_LWE / (2 * beta)); // Large precision
            cc.EvalCompareSwitchPrecompute(pLWE, scaleSign);
        }

        int argmin = 0, argmax = 0;
        for (int i = 1; i < x1.length; i++) {
            if (x1[i] < x1[argmin]) argmin = i;
            if (x1[i] > x1[argmax]) argmax = i;
        }
        System.out.println("Expected minimum value " + x1[argmin] + " at location " + argmin);
        System.out.println("Expected maximum value " + x1[argmax] + " at location " + argmax);

        // Step 4: Encoding and encryption of inputs
        Plaintext ptxt1 = cc.MakeCKKSPackedPlaintext(x1);
        Ciphertext c1 = cc.Encrypt(keys.publicKey(), ptxt1);

        // Step 5: Scheme switching from CKKS to FHEW
        List<Ciphertext> result = alt
                ? cc.EvalMinSchemeSwitchingAlt(c1, keys.publicKey(), numValues, slots)
                : cc.EvalMinSchemeSwitching(c1, keys.publicKey(), numValues, slots);
        checkExtremum("Minimum", "Argmin", cc, keys, result, oneHot, numValues, x1[argmin], argmin, scale);

        result = alt
                ? cc.EvalMaxSchemeSwitchingAlt(c1, keys.publicKey(), numValues, slots)
                : cc.EvalMaxSchemeSwitching(c1, keys.publicKey(), numValues, slots);
        checkExtremum("Maximum", "Argmax", cc, keys, result, oneHot, numValues, x1[argmax], argmax, scale);
    }

    static void checkExtremum(String value, String arg, CryptoContext cc, KeyPair keys, List<Ciphertext> result,
            boolean oneHot, int numValues, double expectedValue, int expectedIndex, double scale) {
        Plaintext ptxt = cc.Decrypt(keys.secretKey(), result.get(0));
        ptxt.SetLength(1);
        System.out.println(value + " value: " + ptxt);
        assertEquals(expectedValue, ptxt.GetRealPackedValue()[0], 0.01 / scale, value + " value");

        ptxt = cc.Decrypt(keys.secretKey(), result.get(1));
        if (oneHot) {
            ptxt.SetLength(numValues);
            System.out.println(arg + " indicator vector: " + ptxt);
            double[] indicator = new double[numValues];
            indicator[expectedIndex] = 1;
            assertClose(indicator, ptxt.GetRealPackedValue(), 0.01);
        } else {
            ptxt.SetLength(1);
            System.out.println(arg + ": " + ptxt);
        }
    }

    @Test
    public void argminViaSchemeSwitching() {
        argmin("ArgminViaSchemeSwitching", FIXEDMANUAL, 16, false, false);
    }

    @Test
    public void argminViaSchemeSwitchingAlt() {
        argmin("ArgminViaSchemeSwitchingAlt", FIXEDAUTO, 16, true, false);
    }

    @Test
    public void argminViaSchemeSwitchingUnit() {
        argmin("ArgminViaSchemeSwitchingUnit", get_native_int() != 128 ? FLEXIBLEAUTOEXT : null, 32, false, true);
    }

    @Test
    public void argminViaSchemeSwitchingAltUnit() {
        argmin("ArgminViaSchemeSwitchingAltUnit", get_native_int() != 128 ? FLEXIBLEAUTOEXT : null, 32, true, true);
    }
}
