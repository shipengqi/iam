package mq

import (
	"fmt"
	"os"
	"strings"
)

// Open 按驱动名构造队列，读取 RABBITMQ_URL / KAFKA_BROKERS 环境变量。
// admin-apiserver 与 worker 共用，避免两处各自维护驱动分支。
func Open(driver string) (Queue, error) {
	switch driver {
	case "", "memory":
		return NewMemoryQueue(256), nil
	case "rabbitmq":
		url := os.Getenv("RABBITMQ_URL")
		if url == "" {
			url = "amqp://guest:guest@localhost:5672/"
		}
		queue, err := NewRabbitMQQueue(url)
		if err != nil {
			return nil, err
		}
		queue.SetRetryDelays(RetryDelaysFromEnv()...)
		return queue, nil
	case "kafka":
		brokers := strings.Split(os.Getenv("KAFKA_BROKERS"), ",")
		if len(brokers) == 1 && brokers[0] == "" {
			brokers = []string{"localhost:9092"}
		}
		for i := range brokers {
			brokers[i] = strings.TrimSpace(brokers[i])
		}
		queue, err := NewKafkaQueue(brokers)
		if err != nil {
			return nil, err
		}
		queue.SetRetryDelays(RetryDelaysFromEnv()...)
		return queue, nil
	default:
		return nil, fmt.Errorf("mq: unsupported driver %q", driver)
	}
}
