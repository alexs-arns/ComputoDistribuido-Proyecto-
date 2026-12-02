package common

//mTLS de gRPC, de Kafka y del REST interno entre Nginx y api-rest
//Los certificados vienen de un Secret de Kubernetes montado en /etc/ssl/certs/grpc con tls.crt,
//tls.key y ca.crt
//
//Cada conexión se activa con su propia variable, que definen los manifiestos de Kubernetes
//GRPC_TLS_DIR para gRPC en common.ServeGRPC y common.DialGRPC
//KAFKA_TLS_DIR para los clientes de Kafka en kafkax
//REST_TLS_DIR para el servidor HTTPS de api-rest, al que llama Nginx
//docker-compose no define ninguna, así que ahí todo va sin TLS
//Las tres apuntan a la misma carpeta, porque cada servicio usa un solo certificado como identidad

import (
	"crypto/tls"    //Configuración TLS (certificados, versión mínima y autenticación del cliente)
	"crypto/x509"   //Lista de CAs de confianza
	"fmt"           //Formato de errores
	"os"            //Lectura del archivo de la CA
	"path/filepath" //Rutas de los archivos del Secret

	"google.golang.org/grpc/credentials" //Credenciales TLS para gRPC
)

// Puerto sin TLS donde, con mTLS activo, se atiende solo el servicio de salud
// Las probes grpc de Kubernetes no hablan TLS, y sin este puerto el kubelet no podría revisar
// los Pods ni marcarlos como listos
const HealthPort = 50052

// Carpeta con tls.crt, tls.key y ca.crt, o cadena vacía si el mTLS está apagado
func TLSDir() string {
	return GetEnv("GRPC_TLS_DIR", "")
}

// Lectura de ca.crt, la CA de confianza que firmó todos los certificados del proyecto
func loadCAPool(dir string) (*x509.CertPool, error) {
	pemCA, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		return nil, fmt.Errorf("failed to read CA cert: %w", err)
	}
	certPool := x509.NewCertPool()
	if !certPool.AppendCertsFromPEM(pemCA) {
		return nil, fmt.Errorf("failed to add CA certificate")
	}
	return certPool, nil
}

// Configuración TLS del servidor, que presenta su certificado y exige uno del cliente firmado
// por la CA
// Una conexión sin certificado, o con uno de otra CA, se rechaza en el handshake
// La usan el servidor gRPC con LoadServerTLSCredentials y el servidor HTTPS de api-rest
func LoadServerTLSConfig(dir string) (*tls.Config, error) {
	certPool, err := loadCAPool(dir)
	if err != nil {
		return nil, err
	}
	serverCert, err := tls.LoadX509KeyPair(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
	if err != nil {
		return nil, fmt.Errorf("failed to load server key pair: %w", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert, //La "m" de mTLS, el cliente también se autentica
		ClientCAs:    certPool,
		MinVersion:   tls.VersionTLS13,
	}, nil
}

// Configuración TLS del cliente, que presenta su certificado y solo acepta un servidor cuyo
// certificado esté firmado por la CA y tenga serverName en su SAN, por ejemplo nginx-gateway o kafka
// La usan el cliente gRPC con LoadClientTLSCredentials y los clientes de Kafka en kafkax
func LoadClientTLSConfig(dir, serverName string) (*tls.Config, error) {
	certPool, err := loadCAPool(dir)
	if err != nil {
		return nil, err
	}
	clientCert, err := tls.LoadX509KeyPair(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
	if err != nil {
		return nil, fmt.Errorf("failed to load client key pair: %w", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{clientCert},
		RootCAs:      certPool,
		ServerName:   serverName, //Debe coincidir con el SAN del certificado del servidor
		MinVersion:   tls.VersionTLS13,
	}, nil
}

// Credenciales TLS de servidor para gRPC a partir de LoadServerTLSConfig
func LoadServerTLSCredentials(dir string) (credentials.TransportCredentials, error) {
	config, err := LoadServerTLSConfig(dir)
	if err != nil {
		return nil, err
	}
	return credentials.NewTLS(config), nil
}

// Credenciales TLS de cliente para gRPC a partir de LoadClientTLSConfig
func LoadClientTLSCredentials(dir, serverName string) (credentials.TransportCredentials, error) {
	config, err := LoadClientTLSConfig(dir, serverName)
	if err != nil {
		return nil, err
	}
	return credentials.NewTLS(config), nil
}
