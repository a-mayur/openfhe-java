package io.github.amayur.openfhe.examples;

import static io.github.amayur.openfhe.OpenFHE.*;
import static org.junit.jupiter.api.Assertions.*;

import io.github.amayur.openfhe.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

// port of openfhe-python examples/pke/simple-integers-serial.py
// the python script uses BINARY; both serialization types are run here
public class SimpleIntegersSerialTest {
    @TempDir Path tmp;

    static void mainAction(CryptoContext cryptoContext, String datafolder, SerType serType) {
        System.out.println("This program requres the subdirectory `" + datafolder
                + "' to exist, otherwise you will get an error writing serializations.");

        // Enable features that you wish to use
        cryptoContext.Enable(PKESchemeFeature.PKE);
        cryptoContext.Enable(PKESchemeFeature.KEYSWITCH);
        cryptoContext.Enable(PKESchemeFeature.LEVELEDSHE);

        // Serialize cryptocontext
        assertTrue(SerializeToFile(datafolder + "/cryptocontext.txt", cryptoContext, serType),
                "Error writing serialization of the crypto context to cryptocontext.txt");
        System.out.println("The cryptocontext has been serialized.");

        // Sample Program: Step 2: Key Generation
        KeyPair keypair = cryptoContext.KeyGen();
        System.out.println("The keypair has been generated.");
        assertTrue(SerializeToFile(datafolder + "/key-public.txt", keypair.publicKey(), serType),
                "Error writing serialization of the public key to key-public.txt");
        System.out.println("The public key has been serialized.");
        assertTrue(SerializeToFile(datafolder + "/key-private.txt", keypair.secretKey(), serType),
                "Error writing serialization of the secret key to key-private.txt");
        System.out.println("The secret key has been serialized.");

        // Generate the relinearization key
        cryptoContext.EvalMultKeyGen(keypair.secretKey());
        System.out.println("The relinearization key has been generated.");
        assertTrue(CryptoContext.SerializeEvalMultKey(datafolder + "/key-eval-mult.txt", serType),
                "Error writing serialization of the eval mult keys to \"key-eval-mult.txt\"");
        System.out.println("The relinearization key has been serialized.");

        // Generate the rotation evaluation keys
        cryptoContext.EvalRotateKeyGen(keypair.secretKey(), new int[] {1, 2, -1, -2});
        System.out.println("The rotation evaluation keys have been generated.");
        assertTrue(CryptoContext.SerializeEvalAutomorphismKey(datafolder + "/key-eval-rot.txt", serType),
                "Error writing serialization of the eval rotate keys to \"key-eval-rot.txt\"");
        System.out.println("The rotation evaluation keys have been serialized.");

        // Sample Program: Step 3: Encryption
        long[] vectorOfInts1 = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
        Plaintext plaintext1 = cryptoContext.MakePackedPlaintext(vectorOfInts1);
        long[] vectorOfInts2 = {3, 2, 1, 4, 5, 6, 7, 8, 9, 10, 11, 12};
        Plaintext plaintext2 = cryptoContext.MakePackedPlaintext(vectorOfInts2);
        long[] vectorOfInts3 = {1, 2, 5, 2, 5, 6, 7, 8, 9, 10, 11, 12};
        Plaintext plaintext3 = cryptoContext.MakePackedPlaintext(vectorOfInts3);

        Ciphertext ciphertext1 = cryptoContext.Encrypt(keypair.publicKey(), plaintext1);
        Ciphertext ciphertext2 = cryptoContext.Encrypt(keypair.publicKey(), plaintext2);
        Ciphertext ciphertext3 = cryptoContext.Encrypt(keypair.publicKey(), plaintext3);
        System.out.println("The plaintexts have been encrypted.");

        assertTrue(SerializeToFile(datafolder + "/ciphertext1.txt", ciphertext1, serType),
                "Error writing serialization of ciphertext 1 to ciphertext1.txt");
        System.out.println("The first ciphertext has been serialized.");
        assertTrue(SerializeToFile(datafolder + "/ciphertext2.txt", ciphertext2, serType),
                "Error writing serialization of ciphertext2 to ciphertext2.txt");
        System.out.println("The second ciphertext has been serialized.");
        assertTrue(SerializeToFile(datafolder + "/ciphertext3.txt", ciphertext3, serType),
                "Error writing serialization of ciphertext3 to ciphertext3.txt");
        System.out.println("The third ciphertext has been serialized.");

        // Sample Program: Step 4: Evaluation
        // OpenFHE maintains an internal map of CryptoContext objects which are
        // indexed by a tag and the tag is applied to both the CryptoContext and some
        // of the keys. When deserializing a context, OpenFHE checks for the tag and
        // if it finds it in the CryptoContext map, it will return the stored version.
        // Hence, we need to clear the context and clear the keys.
        ClearEvalMultKeys();
        CryptoContext.ClearEvalAutomorphismKeys();
        ReleaseAllContexts();

        DeserializeResult<CryptoContext> ccResult = DeserializeCryptoContext(datafolder + "/cryptocontext.txt", serType);
        assertTrue(ccResult.result, "Error reading serialization of the crypto context from cryptocontext.txt");
        CryptoContext cc = ccResult.object;
        System.out.println("The cryptocontext has been deserialized.");

        DeserializeResult<PublicKey> pk = DeserializePublicKey(datafolder + "/key-public.txt", serType);
        assertTrue(pk.result, "Error reading serialization of the public key from key-public.txt");
        System.out.println("The public key has been deserialized.");

        assertTrue(CryptoContext.DeserializeEvalMultKey(datafolder + "/key-eval-mult.txt", serType),
                "Could not deserialize the eval mult key file");
        System.out.println("The relinearization key has been deserialized.");
        assertTrue(CryptoContext.DeserializeEvalAutomorphismKey(datafolder + "/key-eval-rot.txt", serType),
                "Could not deserialize the eval rotation key file");
        System.out.println("Deserialized the eval rotation keys.");

        DeserializeResult<Ciphertext> ct1 = DeserializeCiphertext(datafolder + "/ciphertext1.txt", serType);
        assertTrue(ct1.result, "Could not read the ciphertext");
        System.out.println("The first ciphertext has been deserialized.");
        DeserializeResult<Ciphertext> ct2 = DeserializeCiphertext(datafolder + "/ciphertext2.txt", serType);
        assertTrue(ct2.result, "Could not read the ciphertext");
        System.out.println("The second ciphertext has been deserialized.");
        DeserializeResult<Ciphertext> ct3 = DeserializeCiphertext(datafolder + "/ciphertext3.txt", serType);
        assertTrue(ct3.result, "Could not read the ciphertext");
        System.out.println("The third ciphertext has been deserialized.");

        // Homomorphic additions
        Ciphertext ciphertextAdd12 = cc.EvalAdd(ct1.object, ct2.object);
        Ciphertext ciphertextAddResult = cc.EvalAdd(ciphertextAdd12, ct3.object);
        // Homomorphic multiplications
        Ciphertext ciphertextMult12 = cc.EvalMult(ct1.object, ct2.object);
        Ciphertext ciphertextMultResult = cc.EvalMult(ciphertextMult12, ct3.object);
        // Homomorphic rotations
        Ciphertext ciphertextRot1 = cc.EvalRotate(ct1.object, 1);
        Ciphertext ciphertextRot2 = cc.EvalRotate(ct2.object, 2);
        Ciphertext ciphertextRot3 = cc.EvalRotate(ct3.object, -1);
        Ciphertext ciphertextRot4 = cc.EvalRotate(ct3.object, -2);

        // Sample Program: Step 5: Decryption
        DeserializeResult<PrivateKey> sk = DeserializePrivateKey(datafolder + "/key-private.txt", serType);
        assertTrue(sk.result, "Could not read secret key");
        System.out.println("The secret key has been deserialized.");

        Plaintext plaintextAddResult = cc.Decrypt(sk.object, ciphertextAddResult);
        Plaintext plaintextMultResult = cc.Decrypt(sk.object, ciphertextMultResult);
        Plaintext plaintextRot1 = cc.Decrypt(sk.object, ciphertextRot1);
        Plaintext plaintextRot2 = cc.Decrypt(sk.object, ciphertextRot2);
        Plaintext plaintextRot3 = cc.Decrypt(sk.object, ciphertextRot3);
        Plaintext plaintextRot4 = cc.Decrypt(sk.object, ciphertextRot4);
        // We set the length of the plaintext to the length of the input vector
        plaintextRot1.SetLength(vectorOfInts1.length);
        plaintextRot2.SetLength(vectorOfInts1.length);
        plaintextRot3.SetLength(vectorOfInts1.length);
        plaintextRot4.SetLength(vectorOfInts1.length);

        System.out.println("\nResults of homomorphic computations");
        System.out.println("#1 + #2 + #3: " + plaintextAddResult);
        System.out.println("#1 * #2 * #3: " + plaintextMultResult);
        System.out.println("Left rotation of #1 by 1: " + plaintextRot1);
        System.out.println("Left rotation of #1 by 2: " + plaintextRot2);
        System.out.println("Right rotation of #1 by 1: " + plaintextRot3);
        System.out.println("Right rotation of #1 by 2: " + plaintextRot4);

        assertArrayEquals(new long[] {5, 6, 9, 10, 15, 18, 21, 24, 27, 30, 33, 36},
                Arrays.copyOf(plaintextAddResult.GetPackedValue(), 12));
        assertArrayEquals(new long[] {3, 8, 15, 32, 125, 216, 343, 512, 729, 1000, 1331, 1728},
                Arrays.copyOf(plaintextMultResult.GetPackedValue(), 12));
        assertArrayEquals(new long[] {2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0}, plaintextRot1.GetPackedValue());
        assertArrayEquals(new long[] {1, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0, 0}, plaintextRot2.GetPackedValue());
        assertArrayEquals(new long[] {0, 1, 2, 5, 2, 5, 6, 7, 8, 9, 10, 11}, plaintextRot3.GetPackedValue());
        assertArrayEquals(new long[] {0, 0, 1, 2, 5, 2, 5, 6, 7, 8, 9, 10}, plaintextRot4.GetPackedValue());

        DeserializeResult<Ciphertext> missing = DeserializeCiphertext(datafolder + "/does-not-exist", serType);
        assertFalse(missing.result);
        assertNull(missing.object);
    }

    static String datafolder(Path tmp) throws Exception {
        Path datafolder = tmp.resolve("demoData");
        Files.createDirectories(datafolder);
        return datafolder.toString();
    }

    @ParameterizedTest
    @EnumSource(SerType.class)
    public void simpleIntegersSerial(SerType serType) throws Exception {
        // Sample Program: Step 1: Set CryptoContext
        CCParamsBFVRNS parameters = new CCParamsBFVRNS();
        parameters.SetPlaintextModulus(65537);
        parameters.SetMultiplicativeDepth(2);
        mainAction(GenCryptoContext(parameters), datafolder(tmp), serType);
    }
}
