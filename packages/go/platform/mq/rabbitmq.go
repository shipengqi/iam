package mq

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"sync/atomic"

	amqp "github.com/rabbitmq/amqp091-go"
)

// rabbitExchange 是显式声明的 direct exchange；默认 exchange 不允许 QueueBind。
const rabbitExchange = "iam.events"

// RabbitChannel 是 *amqp.Channel 的最小接口，便于无 broker 单测。
type RabbitChannel interface {
	ExchangeDeclare(name, kind string, durable, autoDelete, internal, noWait bool, args amqp.Table) error
	PublishWithContext(ctx context.Context, exchange, key string, mandatory, immediate bool, msg amqp.Publishing) error
	QueueDeclare(name string, durable, autoDelete, exclusive, noWait bool, args amqp.Table) (amqp.Queue, error)
	QueueBind(name, key, exchange string, noWait bool, args amqp.Table) error
	Consume(queue, consumer string, autoAck, exclusive, noLocal, noWait bool, args amqp.Table) (<-chan amqp.Delivery, error)
	Ack(tag uint64, multiple bool) error
	Nack(tag uint64, multiple, requeue bool) error
	Close() error
}

// RabbitMQQueue 用 direct exchange iam.events 的 routing key 映射 topic，每个消费者组一个持久化队列。
// 发布为 persistent，消费为手动 ACK；handler 返回错误时 NACK 且不重入队（由上层决定补偿）。
type RabbitMQQueue struct {
	ch      RabbitChannel
	conn    io.Closer
	seq     atomic.Uint64
	mu      sync.Mutex
	closing bool
}

// NewRabbitMQQueue 连接 RabbitMQ 并打开 channel。
func NewRabbitMQQueue(url string) (*RabbitMQQueue, error) {
	conn, err := amqp.Dial(url)
	if err != nil {
		return nil, fmt.Errorf("mq: dial rabbitmq: %w", err)
	}
	ch, err := conn.Channel()
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("mq: open rabbitmq channel: %w", err)
	}
	return &RabbitMQQueue{ch: ch, conn: conn}, nil
}

// NewRabbitMQQueueWithChannel 注入自定义 channel，供测试与已有连接复用。
func NewRabbitMQQueueWithChannel(ch RabbitChannel, conn io.Closer) *RabbitMQQueue {
	return &RabbitMQQueue{ch: ch, conn: conn}
}

func (q *RabbitMQQueue) Publish(ctx context.Context, topic string, event Event) error {
	if event.ID == "" {
		event.ID = fmt.Sprintf("evt_%d", q.seq.Add(1))
	}
	body, err := json.Marshal(event)
	if err != nil {
		return err
	}
	return q.ch.PublishWithContext(ctx, rabbitExchange, topic, false, false, amqp.Publishing{
		DeliveryMode: amqp.Persistent,
		ContentType:  "application/json",
		MessageId:    event.ID,
		Timestamp:    event.OccurredAt,
		Body:         body,
	})
}

func (q *RabbitMQQueue) Subscribe(ctx context.Context, topic, group string, handler Handler) error {
	if topic == "" || group == "" {
		return fmt.Errorf("mq: rabbitmq topic/group required")
	}
	queueName := "iam:" + topic + ":" + group
	if err := q.ch.ExchangeDeclare(rabbitExchange, "direct", true, false, false, false, nil); err != nil {
		return fmt.Errorf("mq: declare exchange %s: %w", rabbitExchange, err)
	}
	if _, err := q.ch.QueueDeclare(queueName, true, false, false, false, nil); err != nil {
		return fmt.Errorf("mq: declare queue %s: %w", queueName, err)
	}
	if err := q.ch.QueueBind(queueName, topic, rabbitExchange, false, nil); err != nil {
		return fmt.Errorf("mq: bind queue %s: %w", queueName, err)
	}
	deliveries, err := q.ch.Consume(queueName, "", false, false, false, false, nil)
	if err != nil {
		return fmt.Errorf("mq: consume %s: %w", queueName, err)
	}
	go q.consume(ctx, deliveries, handler)
	return nil
}

func (q *RabbitMQQueue) consume(ctx context.Context, deliveries <-chan amqp.Delivery, handler Handler) {
	for {
		select {
		case <-ctx.Done():
			return
		case delivery, ok := <-deliveries:
			if !ok {
				return
			}
			var event Event
			if err := json.Unmarshal(delivery.Body, &event); err != nil {
				// 毒消息无法解码，直接丢弃，避免无限重投。
				_ = q.ch.Nack(delivery.DeliveryTag, false, false)
				continue
			}
			if err := handler(ctx, event); err != nil {
				_ = q.ch.Nack(delivery.DeliveryTag, false, false)
				continue
			}
			_ = q.ch.Ack(delivery.DeliveryTag, false)
		}
	}
}

func (q *RabbitMQQueue) Close() error {
	q.mu.Lock()
	if q.closing {
		q.mu.Unlock()
		return nil
	}
	q.closing = true
	q.mu.Unlock()
	var errs []error
	if err := q.ch.Close(); err != nil {
		errs = append(errs, err)
	}
	if q.conn != nil {
		if err := q.conn.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("mq: close rabbitmq: %v", errs)
	}
	return nil
}

var _ Queue = (*RabbitMQQueue)(nil)
